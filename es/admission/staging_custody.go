package admission

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"execution-substrate/internal/pathtrust"
)

type custodyIdentity struct {
	Device uint64
	Inode  uint64
	Mode   uint32
	Links  uint64
	UID    int
	GID    int
}

// custodyExpectedNode is invocation-local evidence of one object created by
// the current staging claim. A directory owns its direct-child map. Each map
// key owns one path segment for that unique parent-to-child edge; nodes retain
// neither cumulative paths nor a second copy of the child name.
type custodyExpectedNode struct {
	identity custodyIdentity
	children map[string]*custodyExpectedNode
}

func newCustodyExpectedDirectory(identity custodyIdentity) *custodyExpectedNode {
	return &custodyExpectedNode{
		identity: identity,
		children: make(map[string]*custodyExpectedNode),
	}
}

func newCustodyExpectedFile(identity custodyIdentity) *custodyExpectedNode {
	return &custodyExpectedNode{identity: identity}
}

func (node *custodyExpectedNode) isDirectory() bool {
	return node != nil && custodyIdentityIsDirectory(node.identity) && node.children != nil
}

type qualifiedDirectory struct {
	path           string
	fd             int
	identity       custodyIdentity
	parentPath     string
	parentFD       int
	parentIdentity custodyIdentity
	leafName       string
}

func (directory *qualifiedDirectory) close() error {
	if directory == nil {
		return nil
	}
	var errs []error
	if directory.fd >= 0 {
		errs = append(errs, unix.Close(directory.fd))
		directory.fd = -1
	}
	if directory.parentFD >= 0 {
		errs = append(errs, unix.Close(directory.parentFD))
		directory.parentFD = -1
	}
	return errors.Join(errs...)
}

func (directory *qualifiedDirectory) verifyVisible() error {
	if directory == nil || directory.fd < 0 || directory.parentFD < 0 {
		return fmt.Errorf("qualified directory custody is closed")
	}
	var held unix.Stat_t
	if err := unix.Fstat(directory.fd, &held); err != nil {
		return err
	}
	if !sameCustodyObject(directory.identity, custodyIdentityFromStat(held)) {
		return fmt.Errorf("qualified directory identity changed")
	}
	var heldParent unix.Stat_t
	if err := unix.Fstat(directory.parentFD, &heldParent); err != nil {
		return err
	}
	if !sameCustodyObject(directory.parentIdentity, custodyIdentityFromStat(heldParent)) {
		return fmt.Errorf("qualified directory parent identity changed")
	}
	var visible unix.Stat_t
	if err := unix.Fstatat(directory.parentFD, directory.leafName, &visible, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameCustodyObject(directory.identity, custodyIdentityFromStat(visible)) {
		return fmt.Errorf("visible qualified directory no longer names the held directory")
	}
	reopenedParent, err := openAbsoluteDirectoryNoFollow(directory.parentPath)
	if err != nil {
		return fmt.Errorf("qualified directory ancestry changed: %w", err)
	}
	defer unix.Close(reopenedParent)
	var reopenedParentStat unix.Stat_t
	if err := unix.Fstat(reopenedParent, &reopenedParentStat); err != nil {
		return err
	}
	if !sameCustodyObject(directory.parentIdentity, custodyIdentityFromStat(reopenedParentStat)) {
		return fmt.Errorf("qualified directory ancestry changed")
	}
	return nil
}

type stagingCustody struct {
	stagingRoot     *qualifiedDirectory
	stagingRootPath string
	runID           string
	rootName        string
	parentFD        int
	rootFD          int
	parentIdentity  custodyIdentity
	rootIdentity    custodyIdentity
	owner           executionPlatformStateOwner
	expectedRoot    *custodyExpectedNode
	// syncDirectory writes a directory through to the disk: unix.Fsync, except
	// in a test that watches or refuses it.
	syncDirectory func(directoryFD int) error
	// takenOver: the run root was made by an attempt that stopped, so entries
	// this claim stages may exist already (claimRunRoot).
	takenOver bool
}

// beforeStagingHandoffValidationForTest is a narrow package-test seam used to
// inject a filesystem change after normal materialization and before the final
// read-only handoff validation. Production leaves it nil.
var beforeStagingHandoffValidationForTest func(*stagingCustody)

// beforeStagingChildRegistrationStatForTest is nil in production. Tests use it
// only after controlled creation of a new child and before its identity is
// recorded in the expected tree.
var beforeStagingChildRegistrationStatForTest func(relativePath string, fd int, directory bool)

// stagingStatForTest is nil in production. A test uses it to change what one
// staging object reports, standing in for root, who alone can give an object
// to another user.
var stagingStatForTest func(folder string, name string, stat *unix.Stat_t)

func applyStagingStatForTest(folder string, name string, stat *unix.Stat_t) {
	if stagingStatForTest != nil {
		stagingStatForTest(folder, name, stat)
	}
}

const maximumStageLogNameBytes = 255

// logStageRefusal writes one line for a refused staging try. folder is the
// directory below the staging root, name is the entry in it and problem says
// what is wrong with it. The name can have been written by another process, so
// it is quoted and bounded. The line carries no key, request or caller.
func logStageRefusal(folder string, name string, problem string) {
	if len(name) > maximumStageLogNameBytes {
		name = name[:maximumStageLogNameBytes]
	}
	log.Printf("es submit refused: staging folder %q holds object %q: %s", folder, name, problem)
}

func stageObjectTypeName(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return "a link"
	case unix.S_IFIFO:
		return "a pipe"
	case unix.S_IFSOCK:
		return "a socket"
	case unix.S_IFCHR, unix.S_IFBLK:
		return "a device"
	case unix.S_IFDIR:
		return "a folder"
	case unix.S_IFREG:
		return "a file"
	default:
		return "another kind of object"
	}
}

func describeStageObject(observed custodyIdentity, wantType uint32, owner executionPlatformStateOwner,
	device uint64, checkGID bool, checkMode bool, modeBits uint32) string {
	if observed.Mode&unix.S_IFMT != wantType {
		return stageObjectTypeName(observed.Mode) + " where " + stageObjectTypeName(wantType) + " belongs"
	}
	if wantType == unix.S_IFREG && observed.Links != 1 {
		return "more than one name"
	}
	if observed.UID != owner.UID {
		return "another owner"
	}
	if checkGID && observed.GID != owner.GID {
		return "another group"
	}
	if observed.Device != device {
		return "another device"
	}
	if checkMode && observed.Mode&0o7777 != modeBits&0o7777 {
		return "another mode"
	}
	return "another object in its place"
}

func stageFolderBelowRoot(runID string, relativeDir string) string {
	if relativeDir == "" {
		return runID
	}
	return runID + "/" + relativeDir
}

func stageParentFolder(folder string) string {
	parent := pathDir(folder)
	if parent == "" {
		return "."
	}
	return parent
}

func stageObjectAt(parentFD int, name string) (custodyIdentity, bool) {
	var stat unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return custodyIdentity{}, false
	}
	return custodyIdentityFromStat(stat), true
}

func stageLookupProblem(err error) string {
	if errors.Is(err, unix.ENOENT) {
		return "missing"
	}
	return "it could not be looked at: " + err.Error()
}

func stageOpenProblem(parentFD int, name string, err error, wantType uint32,
	owner executionPlatformStateOwner, device uint64) string {
	if observed, ok := stageObjectAt(parentFD, name); ok {
		return describeStageObject(observed, wantType, owner, device, true, false, 0)
	}
	if errors.Is(err, unix.ENOENT) {
		return "missing"
	}
	return "it could not be opened: " + err.Error()
}

func logStageMismatch(folder string, name string, expected custodyIdentity,
	observed custodyIdentity, owner executionPlatformStateOwner) {
	problem := describeStageObject(observed, expected.Mode&unix.S_IFMT, owner, expected.Device, true, true, expected.Mode&0o7777)
	logStageRefusal(folder, name, problem)
}

// stagedFileModes and stagedDirectoryModes return every mode staging gives
// the entries it creates in a claimed run staging root. The configured-Submit
// startup probe stages one entry of each (probeStagedEntries in
// execution_roots.go), and ensureDirectory and writeFile refuse any other
// mode, so a mode cannot reach staging without reaching the startup probe.
func stagedFileModes() []os.FileMode {
	return []os.FileMode{
		retainedResultBundleFileMode,
		stableStageFileMode,
		stableStageExecFileMode,
		governedMountFileMode,
		governedMountExecFileMode,
	}
}

func stagedDirectoryModes() []os.FileMode {
	return []os.FileMode{
		stableStageDirMode,
		governedMountDirMode,
	}
}

func stagedModeProbedAtStartup(modes []os.FileMode, mode os.FileMode) bool {
	for _, probed := range modes {
		if mode == probed {
			return true
		}
	}
	return false
}

// requireOpenedDirectoryOwnedByRootsUser refuses a directory that this process
// created and then opened by name, unless its owning user already is the
// execution roots' owning user. There is no call that creates a directory and
// opens it in one step, so between the two another user who may rename
// entries of the parent can put a directory of somebody else's in its place.
// Every caller then changes the directory's owner and mode. ES only ever needs
// to change the group of a directory it created, because the entries it
// creates must already belong to the roots' owning user: the startup probe
// requires it, and retained result directories, which ES never gives an owner,
// need it anyway. So ES refuses before any owner or mode change, and never
// gives somebody else's directory to the roots' owner.
// When where names a folder and an object, the refusal log names the owner
// that the test seam reported for that object.
func requireOpenedDirectoryOwnedByRootsUser(fd int, owner executionPlatformStateOwner, label string, where ...string) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if len(where) == 2 {
		applyStagingStatForTest(where[0], where[1], &stat)
	}
	if custodyIdentityFromStat(stat).UID != owner.UID {
		return fmt.Errorf("%s does not belong to the execution roots' owning user", label)
	}
	return nil
}

// stagingTree is read-only descriptor custody for a run tree. Unlike
// stagingCustody it has no materialization ownership and is used only for
// read-only result packaging. Neither type confers run-root deletion authority.
type stagingTree struct {
	stagingRoot    *qualifiedDirectory
	parentFD       int
	rootFD         int
	rootName       string
	parentIdentity custodyIdentity
	rootIdentity   custodyIdentity
}

func openStagingTreeFromQualifiedRoot(parent *qualifiedDirectory, runID string) (*stagingTree, error) {
	if !validCustodyComponent(runID) {
		if parent != nil {
			_ = parent.close()
		}
		return nil, fmt.Errorf("run id is not a safe staging name")
	}
	if parent == nil {
		return nil, fmt.Errorf("qualified staging root is required")
	}
	if err := parent.verifyVisible(); err != nil {
		_ = parent.close()
		return nil, err
	}
	rootFD, err := platformOpenAtNoFollow(parent.fd, runID, unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
	if err != nil {
		_ = parent.close()
		return nil, err
	}
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil {
		_ = unix.Close(rootFD)
		_ = parent.close()
		return nil, err
	}
	tree := &stagingTree{
		stagingRoot:    parent,
		parentFD:       parent.fd,
		rootFD:         rootFD,
		rootName:       runID,
		parentIdentity: parent.identity,
		rootIdentity:   custodyIdentityFromStat(rootStat),
	}
	if !custodyIdentityIsDirectory(tree.rootIdentity) || tree.rootIdentity.Device != tree.parentIdentity.Device {
		_ = tree.close()
		return nil, fmt.Errorf("staging tree root has an invalid identity")
	}
	if err := tree.verifyVisible(); err != nil {
		_ = tree.close()
		return nil, err
	}
	return tree, nil
}

func (tree *stagingTree) verifyVisible() error {
	if tree == nil || tree.parentFD < 0 || tree.rootFD < 0 {
		return fmt.Errorf("staging tree custody is closed")
	}
	if err := tree.stagingRoot.verifyVisible(); err != nil {
		return err
	}
	var parentStat unix.Stat_t
	if err := unix.Fstat(tree.parentFD, &parentStat); err != nil {
		return err
	}
	if !sameCustodyObject(tree.parentIdentity, custodyIdentityFromStat(parentStat)) {
		return fmt.Errorf("staging tree parent identity changed")
	}
	var rootStat unix.Stat_t
	if err := unix.Fstat(tree.rootFD, &rootStat); err != nil {
		return err
	}
	if !sameCustodyObject(tree.rootIdentity, custodyIdentityFromStat(rootStat)) {
		return fmt.Errorf("staging tree root identity changed")
	}
	var visibleStat unix.Stat_t
	if err := unix.Fstatat(tree.parentFD, tree.rootName, &visibleStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameCustodyObject(tree.rootIdentity, custodyIdentityFromStat(visibleStat)) {
		return fmt.Errorf("visible staging tree no longer names the held root")
	}
	return nil
}

func (tree *stagingTree) openDirectory(relativePath string) (int, error) {
	relativePath, err := cleanCustodyRelative(relativePath, true)
	if err != nil {
		return -1, err
	}
	if err := tree.verifyVisible(); err != nil {
		return -1, err
	}
	currentFD, err := platformOpenAtNoFollow(tree.rootFD, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
	if err != nil {
		return -1, err
	}
	if relativePath == "" {
		return currentFD, nil
	}
	for _, component := range strings.Split(relativePath, "/") {
		nextFD, err := platformOpenAtNoFollow(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
		if err != nil {
			_ = unix.Close(currentFD)
			return -1, err
		}
		var stat unix.Stat_t
		if err := unix.Fstat(nextFD, &stat); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(currentFD)
			return -1, err
		}
		identity := custodyIdentityFromStat(stat)
		if !custodyIdentityIsDirectory(identity) || identity.Device != tree.rootIdentity.Device {
			_ = unix.Close(nextFD)
			_ = unix.Close(currentFD)
			return -1, fmt.Errorf("staging tree contains an invalid directory")
		}
		_ = unix.Close(currentFD)
		currentFD = nextFD
	}
	return currentFD, nil
}

func (tree *stagingTree) close() error {
	if tree == nil {
		return nil
	}
	var errs []error
	if tree.rootFD >= 0 {
		errs = append(errs, unix.Close(tree.rootFD))
		tree.rootFD = -1
	}
	if tree.stagingRoot != nil {
		errs = append(errs, tree.stagingRoot.close())
		tree.stagingRoot = nil
		tree.parentFD = -1
	}
	return errors.Join(errs...)
}

func custodyIdentityFromStat(stat unix.Stat_t) custodyIdentity {
	return custodyIdentity{
		Device: uint64(stat.Dev),
		Inode:  uint64(stat.Ino),
		Mode:   uint32(stat.Mode),
		Links:  uint64(stat.Nlink),
		UID:    int(stat.Uid),
		GID:    int(stat.Gid),
	}
}

func sameCustodyObject(left custodyIdentity, right custodyIdentity) bool {
	return left.Device == right.Device && left.Inode == right.Inode && (left.Mode&unix.S_IFMT) == (right.Mode&unix.S_IFMT)
}

// sameCustodyRecordedMode compares the file type and all Unix mode bits that
// custody records as exact, without comparing unrelated stat metadata.
func sameCustodyRecordedMode(left uint32, right uint32) bool {
	const modeMask uint32 = unix.S_IFMT | 0o7777
	return left&modeMask == right&modeMask
}

func custodyIdentityIsDirectory(identity custodyIdentity) bool {
	return identity.Mode&unix.S_IFMT == unix.S_IFDIR
}

func custodyIdentityIsRegular(identity custodyIdentity) bool {
	return identity.Mode&unix.S_IFMT == unix.S_IFREG
}

func openQualifiedDirectory(path string, create bool, createMode uint32) (*qualifiedDirectory, error) {
	return openQualifiedDirectoryClean(filepath.Clean(strings.TrimSpace(path)), create, createMode)
}

func openQualifiedDirectoryExact(path string) (*qualifiedDirectory, error) {
	if filepath.Clean(path) != path {
		return nil, fmt.Errorf("qualified directory must be a clean path")
	}
	return openQualifiedDirectoryClean(path, false, 0)
}

func openQualifiedDirectoryClean(cleanPath string, create bool, createMode uint32) (*qualifiedDirectory, error) {
	if !filepath.IsAbs(cleanPath) || cleanPath == string(os.PathSeparator) {
		return nil, fmt.Errorf("qualified directory must be an absolute non-root path")
	}

	currentFD, err := unix.Open(string(os.PathSeparator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parentFD := -1
	closeCurrent := true
	defer func() {
		if closeCurrent {
			_ = unix.Close(currentFD)
			if parentFD >= 0 && parentFD != currentFD {
				_ = unix.Close(parentFD)
			}
		}
	}()

	components := strings.Split(strings.TrimPrefix(cleanPath, string(os.PathSeparator)), string(os.PathSeparator))
	parentPath := string(os.PathSeparator)
	for index, component := range components {
		if !validCustodyComponent(component) {
			return nil, fmt.Errorf("qualified directory contains an invalid component")
		}
		nextFD, openErr := platformOpenAtNoFollow(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY, 0, false)
		if openErr != nil && create && errors.Is(openErr, unix.ENOENT) {
			if mkdirErr := unix.Mkdirat(currentFD, component, createMode); mkdirErr != nil && !errors.Is(mkdirErr, unix.EEXIST) {
				return nil, mkdirErr
			}
			nextFD, openErr = platformOpenAtNoFollow(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY, 0, false)
		}
		if openErr != nil {
			return nil, openErr
		}
		if index == len(components)-1 {
			parentFD = currentFD
			currentFD = nextFD
			if index > 0 {
				parentPath = string(os.PathSeparator) + filepath.Join(components[:index]...)
			}
			break
		}
		if err := unix.Close(currentFD); err != nil {
			_ = unix.Close(nextFD)
			return nil, err
		}
		currentFD = nextFD
	}

	var stat unix.Stat_t
	if err := unix.Fstat(currentFD, &stat); err != nil {
		return nil, err
	}
	identity := custodyIdentityFromStat(stat)
	if !custodyIdentityIsDirectory(identity) {
		return nil, fmt.Errorf("qualified path is not a directory")
	}
	var parentStat unix.Stat_t
	if err := unix.Fstat(parentFD, &parentStat); err != nil {
		return nil, err
	}
	closeCurrent = false
	return &qualifiedDirectory{
		path:           cleanPath,
		fd:             currentFD,
		identity:       identity,
		parentPath:     filepath.Clean(parentPath),
		parentFD:       parentFD,
		parentIdentity: custodyIdentityFromStat(parentStat),
		leafName:       components[len(components)-1],
	}, nil
}

func openAbsoluteDirectoryNoFollow(path string) (int, error) {
	cleanPath := filepath.Clean(path)
	if cleanPath == string(os.PathSeparator) {
		return unix.Open(cleanPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	}
	// Callers supply custody paths or checked descriptor presentations. Rewalk
	// their exact components; configured-root normalization happens earlier.
	directory, err := openQualifiedDirectoryExact(cleanPath)
	if err != nil {
		return -1, err
	}
	fd := directory.fd
	directory.fd = -1
	_ = directory.close()
	return fd, nil
}

func validCustodyComponent(component string) bool {
	return component != "" && component != "." && component != ".." && !strings.ContainsRune(component, os.PathSeparator)
}

func cleanCustodyRelative(path string, allowRoot bool) (string, error) {
	cleaned := filepath.ToSlash(filepath.Clean(path))
	if cleaned == "." && allowRoot {
		return "", nil
	}
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("custody path is outside the claimed root")
	}
	for _, component := range strings.Split(cleaned, "/") {
		if !validCustodyComponent(component) {
			return "", fmt.Errorf("custody path contains an invalid component")
		}
	}
	return cleaned, nil
}

func claimStagingCustody(stagingRootPath string, runID string, owner executionPlatformStateOwner) (*stagingCustody, error) {
	parent, err := openQualifiedDirectory(stagingRootPath, false, 0)
	if err != nil {
		return nil, err
	}
	return claimStagingCustodyFromQualifiedRoot(parent, runID, owner)
}

func claimStagingCustodyFromQualifiedRoot(parent *qualifiedDirectory, runID string, owner executionPlatformStateOwner) (*stagingCustody, error) {
	return claimRunRoot(parent, runID, owner, newRunRoot)
}

// runRootClaim says how a claim gets its run root.
type runRootClaim uint8

const (
	// newRunRoot makes the root of a run that only this call knows.
	newRunRoot runRootClaim = iota
	// newKeyedRunRoot makes and locks the root of a keyed run, which another
	// submit with the same key may look for at any time.
	newKeyedRunRoot
	// stoppedKeyedRunRoot locks the root that an earlier attempt at the same
	// keyed run left behind.
	stoppedKeyedRunRoot
)

// runRootBusyError: another live claim holds the lock of the keyed run root.
type runRootBusyError struct{}

func (runRootBusyError) Error() string { return "run staging root is in use" }

// claimRunRoot is the only constructor of a stagingCustody.
//
// A keyed run root is locked for as long as the custody is open. The kernel
// ends the lock with the process that holds it, so a root that can be locked
// has no live owner. Nothing in the root changes before the lock is held: a
// live owner compares the metadata of what it staged.
func claimRunRoot(parent *qualifiedDirectory, runID string, owner executionPlatformStateOwner, claim runRootClaim) (*stagingCustody, error) {
	if !validCustodyComponent(runID) {
		if parent != nil {
			_ = parent.close()
		}
		return nil, fmt.Errorf("run id is not a safe staging name")
	}
	if parent == nil {
		return nil, fmt.Errorf("qualified staging root is required")
	}
	custody := &stagingCustody{
		stagingRoot:     parent,
		stagingRootPath: parent.path,
		runID:           runID,
		rootName:        runID,
		parentFD:        parent.fd,
		rootFD:          -1,
		parentIdentity:  parent.identity,
		owner:           owner,
		syncDirectory:   unix.Fsync,
		takenOver:       claim == stoppedKeyedRunRoot,
	}
	failAfterCreation := func(cause error) (*stagingCustody, error) {
		_ = custody.close()
		return nil, cause
	}
	if err := parent.verifyVisible(); err != nil {
		_ = custody.close()
		return nil, err
	}
	if !custody.takenOver {
		if err := unix.Mkdirat(custody.parentFD, runID, uint32(stableStageDirMode)); err != nil {
			_ = custody.close()
			return nil, fmt.Errorf("exclusively create run staging root: %w", err)
		}
	}
	var claimedStat unix.Stat_t
	if err := unix.Fstatat(custody.parentFD, runID, &claimedStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return failAfterCreation(fmt.Errorf("verify exclusive run staging claim: %w", err))
	}
	applyStagingStatForTest(".", runID, &claimedStat)
	custody.rootIdentity = custodyIdentityFromStat(claimedStat)
	if !custodyIdentityIsDirectory(custody.rootIdentity) || custody.rootIdentity.Device != custody.parentIdentity.Device {
		logStageRefusal(".", runID, describeStageObject(custody.rootIdentity, unix.S_IFDIR, owner, custody.parentIdentity.Device, true, false, 0))
		return failAfterCreation(fmt.Errorf("exclusive run staging claim has an invalid identity"))
	}
	rootFD, err := platformOpenAtNoFollow(custody.parentFD, runID, unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
	if err != nil {
		logStageRefusal(".", runID, stageOpenProblem(custody.parentFD, runID, err, unix.S_IFDIR, owner, custody.parentIdentity.Device))
		return failAfterCreation(err)
	}
	custody.rootFD = rootFD
	var openedStat unix.Stat_t
	if err := unix.Fstat(rootFD, &openedStat); err != nil {
		return failAfterCreation(err)
	}
	if !sameCustodyObject(custody.rootIdentity, custodyIdentityFromStat(openedStat)) {
		logStageMismatch(".", runID, custody.rootIdentity, custodyIdentityFromStat(openedStat), owner)
		return failAfterCreation(fmt.Errorf("exclusive run staging claim identity changed"))
	}
	if claim != newRunRoot {
		if err := unix.Flock(rootFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
			if errors.Is(err, unix.EWOULDBLOCK) {
				err = runRootBusyError{}
			}
			return failAfterCreation(fmt.Errorf("lock run staging root: %w", err))
		}
	}
	if err := requireOpenedDirectoryOwnedByRootsUser(rootFD, owner, "claimed staging root", ".", runID); err != nil {
		problem := describeStageObject(custody.rootIdentity, unix.S_IFDIR, owner, custody.parentIdentity.Device, true, false, 0)
		if problem == "another object in its place" {
			problem = "it could not be looked at: " + err.Error()
		}
		logStageRefusal(".", runID, problem)
		return failAfterCreation(err)
	}
	if err := unix.Fchown(rootFD, owner.UID, owner.GID); err != nil {
		return failAfterCreation(err)
	}
	if err := unix.Fchmod(rootFD, uint32(stableStageDirMode)); err != nil {
		return failAfterCreation(err)
	}
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil {
		return failAfterCreation(err)
	}
	applyStagingStatForTest(".", runID, &rootStat)
	custody.rootIdentity = custodyIdentityFromStat(rootStat)
	if !custodyIdentityIsDirectory(custody.rootIdentity) ||
		custody.rootIdentity.Links < 1 ||
		custody.rootIdentity.Device != custody.parentIdentity.Device ||
		custody.rootIdentity.UID != owner.UID ||
		custody.rootIdentity.GID != owner.GID ||
		!sameCustodyRecordedMode(custody.rootIdentity.Mode, unix.S_IFDIR|uint32(stableStageDirMode)) {
		logStageRefusal(".", runID, describeStageObject(custody.rootIdentity, unix.S_IFDIR, owner,
			custody.parentIdentity.Device, true, true, uint32(stableStageDirMode)))
		return failAfterCreation(fmt.Errorf("claimed staging root has an invalid identity"))
	}
	custody.expectedRoot = newCustodyExpectedDirectory(custody.rootIdentity)
	return custody, nil
}

func (custody *stagingCustody) ensureDirectory(relativePath string, mode os.FileMode) error {
	if !stagedModeProbedAtStartup(stagedDirectoryModes(), mode) {
		return fmt.Errorf("staging directory mode %04o is not proved by the startup probe", uint32(mode))
	}
	relativePath, err := cleanCustodyRelative(relativePath, true)
	if err != nil {
		return err
	}
	if relativePath == "" {
		return custody.verifyVisibleRootIdentity()
	}

	currentFD, currentNode, err := custody.openRegisteredDirectoryNode("")
	if err != nil {
		return err
	}
	currentRelativePath := ""
	for _, component := range strings.Split(relativePath, "/") {
		if currentRelativePath == "" {
			currentRelativePath = component
		} else {
			currentRelativePath += "/" + component
		}
		nextFD, next, err := custody.ensureChildDirectory(currentFD, currentNode, component, currentRelativePath, mode)
		closeErr := unix.Close(currentFD)
		if err != nil {
			return err
		}
		if closeErr != nil {
			_ = unix.Close(nextFD)
			return closeErr
		}
		currentFD = nextFD
		currentNode = next
	}
	return unix.Close(currentFD)
}

// ensureChildDirectory opens the directory called name in a directory of the
// claim that is open as parentFD, and creates and registers it first when the
// claim has none of that name. relativePath is its path below the run root.
// The caller closes the returned descriptor.
func (custody *stagingCustody) ensureChildDirectory(parentFD int, parent *custodyExpectedNode, name string, relativePath string, mode os.FileMode) (int, *custodyExpectedNode, error) {
	folder := stageFolderBelowRoot(custody.runID, pathDir(relativePath))
	expected, known := parent.children[name]
	if known && (!expected.isDirectory() || os.FileMode(expected.identity.Mode).Perm() != mode.Perm()) {
		return -1, nil, fmt.Errorf("staging directory registration conflicts with an owned child")
	}
	if !known {
		err := unix.Mkdirat(parentFD, name, uint32(mode.Perm()))
		if err != nil && !(custody.takenOver && errors.Is(err, unix.EEXIST)) {
			if observed, ok := stageObjectAt(parentFD, name); ok {
				logStageRefusal(folder, name, describeStageObject(observed, unix.S_IFDIR, custody.owner, custody.rootIdentity.Device, true, false, 0))
			}
			return -1, nil, fmt.Errorf("exclusively create staging directory: %w", err)
		}
	}
	directoryFD, err := platformOpenAtNoFollow(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
	if err != nil {
		logStageRefusal(folder, name, stageOpenProblem(parentFD, name, err, unix.S_IFDIR, custody.owner, custody.rootIdentity.Device))
		return -1, nil, err
	}
	keepOpen := false
	defer func() {
		if !keepOpen {
			_ = unix.Close(directoryFD)
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(directoryFD, &stat); err != nil {
		return -1, nil, err
	}
	applyStagingStatForTest(folder, name, &stat)
	identity := custodyIdentityFromStat(stat)
	if !custodyIdentityIsDirectory(identity) || identity.Device != custody.rootIdentity.Device {
		logStageRefusal(folder, name, describeStageObject(identity, unix.S_IFDIR, custody.owner, custody.rootIdentity.Device, true, false, 0))
		return -1, nil, fmt.Errorf("staging directory has an invalid identity")
	}
	if known && !sameCustodyObject(expected.identity, identity) {
		logStageMismatch(folder, name, expected.identity, identity, custody.owner)
		return -1, nil, fmt.Errorf("staging directory was replaced")
	}
	if err := requireOpenedDirectoryOwnedByRootsUser(directoryFD, custody.owner, "staging directory", folder, name); err != nil {
		problem := describeStageObject(identity, unix.S_IFDIR, custody.owner, custody.rootIdentity.Device, true, false, 0)
		if problem == "another object in its place" {
			problem = "it could not be looked at: " + err.Error()
		}
		logStageRefusal(folder, name, problem)
		return -1, nil, err
	}
	if err := unix.Fchown(directoryFD, custody.owner.UID, custody.owner.GID); err != nil {
		return -1, nil, err
	}
	if err := unix.Fchmod(directoryFD, uint32(mode.Perm())); err != nil {
		return -1, nil, err
	}
	if !known && beforeStagingChildRegistrationStatForTest != nil {
		beforeStagingChildRegistrationStatForTest(relativePath, directoryFD, true)
	}
	if err := unix.Fstat(directoryFD, &stat); err != nil {
		return -1, nil, err
	}
	applyStagingStatForTest(folder, name, &stat)
	identity = custodyIdentityFromStat(stat)
	modeBits := uint32(mode.Perm())
	if !custodyIdentityIsDirectory(identity) ||
		identity.Device != custody.rootIdentity.Device ||
		identity.UID != custody.owner.UID ||
		identity.GID != custody.owner.GID ||
		!sameCustodyRecordedMode(identity.Mode, unix.S_IFDIR|modeBits) {
		logStageRefusal(folder, name, describeStageObject(identity, unix.S_IFDIR, custody.owner,
			custody.rootIdentity.Device, true, true, modeBits))
		return -1, nil, fmt.Errorf("staging directory has an invalid identity")
	}
	if !known {
		expected = newCustodyExpectedDirectory(identity)
		parent.children[strings.Clone(name)] = expected
	} else if !custody.validExpectedIdentity(expected.identity, identity) {
		logStageMismatch(folder, name, expected.identity, identity, custody.owner)
		return -1, nil, fmt.Errorf("staging directory registration changed")
	}
	keepOpen = true
	return directoryFD, expected, nil
}

func (custody *stagingCustody) writeFile(relativePath string, content []byte, mode os.FileMode) error {
	return custody.writeFileWithHook(relativePath, content, mode, nil)
}

func (custody *stagingCustody) writeFileWithHook(relativePath string, content []byte, mode os.FileMode, afterCreate func(parentFD int, name string) error) error {
	if !stagedModeProbedAtStartup(stagedFileModes(), mode) {
		return fmt.Errorf("staging file mode %04o is not proved by the startup probe", uint32(mode))
	}
	relativePath, err := cleanCustodyRelative(relativePath, false)
	if err != nil {
		return err
	}
	parentPath := pathDir(relativePath)
	if err := custody.ensureDirectory(parentPath, stableStageDirMode); err != nil {
		return err
	}
	parentFD, parentNode, err := custody.openRegisteredDirectoryNode(parentPath)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	return custody.createFile(parentFD, parentNode, pathBase(relativePath), relativePath, content, mode, afterCreate)
}

// createFile creates, fills, syncs and registers the file called name in a
// directory of the claim that is open as parentFD. relativePath is its path
// below the run root.
func (custody *stagingCustody) createFile(parentFD int, parent *custodyExpectedNode, name string, relativePath string, content []byte, mode os.FileMode, afterCreate func(parentFD int, name string) error) error {
	folder := stageFolderBelowRoot(custody.runID, pathDir(relativePath))
	if _, exists := parent.children[name]; exists {
		return fmt.Errorf("staging file is already owned")
	}
	fileFD, err := platformOpenAtNoFollow(parentFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, uint32(mode.Perm()), true)
	if custody.takenOver && errors.Is(err, unix.EEXIST) {
		fileFD, err = custody.reopenStagedFile(parentFD, name, relativePath)
	} else if err != nil {
		logStageRefusal(folder, name, stageOpenProblem(parentFD, name, err, unix.S_IFREG, custody.owner, custody.rootIdentity.Device))
	}
	if err != nil {
		return fmt.Errorf("exclusively create staging file: %w", err)
	}
	// The claimed root retains an incomplete leaf on failure. A path-based
	// unlink cannot prove that this name still denotes the object opened here.
	defer unix.Close(fileFD)
	if afterCreate != nil {
		if err := afterCreate(parentFD, name); err != nil {
			return err
		}
	}
	if err := unix.Fchown(fileFD, custody.owner.UID, custody.owner.GID); err != nil {
		return err
	}
	if err := unix.Fchmod(fileFD, uint32(mode.Perm())); err != nil {
		return err
	}
	if err := writeAllDescriptor(fileFD, content); err != nil {
		return err
	}
	if err := unix.Fsync(fileFD); err != nil {
		return err
	}
	if beforeStagingChildRegistrationStatForTest != nil {
		beforeStagingChildRegistrationStatForTest(relativePath, fileFD, false)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fileFD, &stat); err != nil {
		return err
	}
	applyStagingStatForTest(folder, name, &stat)
	identity := custodyIdentityFromStat(stat)
	modeBits := uint32(mode.Perm())
	if !custodyIdentityIsRegular(identity) ||
		identity.Links != 1 ||
		identity.Device != custody.rootIdentity.Device ||
		identity.UID != custody.owner.UID ||
		identity.GID != custody.owner.GID ||
		!sameCustodyRecordedMode(identity.Mode, unix.S_IFREG|modeBits) {
		logStageRefusal(folder, name, describeStageObject(identity, unix.S_IFREG, custody.owner,
			custody.rootIdentity.Device, true, true, modeBits))
		return fmt.Errorf("staging file has an invalid identity")
	}
	parent.children[strings.Clone(name)] = newCustodyExpectedFile(identity)
	return nil
}

// reopenStagedFile opens a file that the stopped attempt left in the run root
// this claim took over and empties it, for the caller to write. A file that
// holds the right bytes is emptied too: they can be in memory only. When a sync
// fails, Linux reports it once and keeps the bytes, so a later sync says
// nothing about them, and ext4 can lose them even when they are written over.
// relativePath is its path below the run root, for the refusal log.
func (custody *stagingCustody) reopenStagedFile(parentFD int, name string, relativePath string) (int, error) {
	folder := stageFolderBelowRoot(custody.runID, pathDir(relativePath))
	// Opened for reading too, a pipe does not wait for a reader.
	fd, err := platformOpenAtNoFollow(parentFD, name, unix.O_RDWR, 0, true)
	if err != nil {
		logStageRefusal(folder, name, stageOpenProblem(parentFD, name, err, unix.S_IFREG, custody.owner, custody.rootIdentity.Device))
		return -1, err
	}
	fail := func(cause error) (int, error) {
		_ = unix.Close(fd)
		return -1, cause
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fail(err)
	}
	applyStagingStatForTest(folder, name, &stat)
	identity := custodyIdentityFromStat(stat)
	if !custodyIdentityIsRegular(identity) || identity.Links != 1 ||
		identity.Device != custody.rootIdentity.Device || identity.UID != custody.owner.UID {
		logStageRefusal(folder, name, describeStageObject(identity, unix.S_IFREG, custody.owner,
			custody.rootIdentity.Device, false, false, 0))
		return fail(fmt.Errorf("existing staging file has an invalid identity"))
	}
	if err := unix.Ftruncate(fd, 0); err != nil {
		return fail(err)
	}
	return fd, nil
}

// custodyTreeWriter writes below one directory of a claim and holds open the
// directories on the path to where it last wrote. Given its files and
// directories in the order of compareTreePaths, it opens each directory once,
// however many files lie below it. The handoff validation compares all it
// wrote with what it registered.
type custodyTreeWriter struct {
	custody *stagingCustody
	root    string
	mode    os.FileMode
	path    []custodyHeldDirectory
}

// newTreeWriter returns a writer below the claim's directory root, which
// creates directories with mode. The caller closes it.
func (custody *stagingCustody) newTreeWriter(root string, mode os.FileMode) (*custodyTreeWriter, error) {
	if !stagedModeProbedAtStartup(stagedDirectoryModes(), mode) {
		return nil, fmt.Errorf("staging directory mode %04o is not proved by the startup probe", uint32(mode))
	}
	rootFD, rootNode, err := custody.openRegisteredDirectoryNode(root)
	if err != nil {
		return nil, err
	}
	held := custodyHeldDirectory{custodyExpectedChild: custodyExpectedChild{node: rootNode}, fd: rootFD}
	return &custodyTreeWriter{custody: custody, root: root, mode: mode, path: []custodyHeldDirectory{held}}, nil
}

// enterDirectory makes the directory at relativePath below the writer's root
// the innermost one it holds, and creates what is missing of it. It closes the
// held directories that are not on the way there.
func (writer *custodyTreeWriter) enterDirectory(relativePath string) error {
	var names []string
	if relativePath != "" {
		names = strings.Split(relativePath, "/")
	}
	shared := 0
	for shared < len(names) && shared+1 < len(writer.path) && writer.path[shared+1].name == names[shared] {
		shared++
	}
	if err := writer.closeBelow(shared + 1); err != nil {
		return err
	}
	for index := shared; index < len(names); index++ {
		name := names[index]
		if !validCustodyComponent(name) {
			return fmt.Errorf("staging path has an invalid component")
		}
		parent := &writer.path[index]
		path := writer.root + "/" + strings.Join(names[:index+1], "/")
		fd, node, err := writer.custody.ensureChildDirectory(parent.fd, parent.node, name, path, writer.mode)
		if err != nil {
			return err
		}
		writer.path = append(writer.path, custodyHeldDirectory{custodyExpectedChild: custodyExpectedChild{name: name, node: node}, fd: fd})
	}
	return nil
}

// writeFile stages one file at relativePath below the writer's root.
func (writer *custodyTreeWriter) writeFile(relativePath string, content []byte, mode os.FileMode) error {
	if !stagedModeProbedAtStartup(stagedFileModes(), mode) {
		return fmt.Errorf("staging file mode %04o is not proved by the startup probe", uint32(mode))
	}
	directory, name := pathDir(relativePath), pathBase(relativePath)
	if !validCustodyComponent(name) {
		return fmt.Errorf("staging path has an invalid component")
	}
	if err := writer.enterDirectory(directory); err != nil {
		return err
	}
	parent := &writer.path[len(writer.path)-1]
	return writer.custody.createFile(parent.fd, parent.node, name, writer.root+"/"+relativePath, content, mode, nil)
}

// closeBelow closes the held directories from the given depth on, the
// innermost first.
func (writer *custodyTreeWriter) closeBelow(depth int) error {
	var errs []error
	for len(writer.path) > depth {
		last := len(writer.path) - 1
		errs = append(errs, unix.Close(writer.path[last].fd))
		writer.path = writer.path[:last]
	}
	return errors.Join(errs...)
}

func (writer *custodyTreeWriter) close() error { return writer.closeBelow(0) }

// compareTreePaths orders slash-separated paths name by name, so that all that
// lies below a directory comes right after the directory itself.
func compareTreePaths(a string, b string) int {
	for {
		nameA, restA, deeperA := strings.Cut(a, "/")
		nameB, restB, deeperB := strings.Cut(b, "/")
		if order := strings.Compare(nameA, nameB); order != 0 {
			return order
		}
		if !deeperA || !deeperB {
			return len(a) - len(b)
		}
		a, b = restA, restB
	}
}

func (custody *stagingCustody) openRegisteredDirectory(relativePath string) (int, error) {
	fd, _, err := custody.openRegisteredDirectoryNode(relativePath)
	return fd, err
}

func (custody *stagingCustody) openRegisteredDirectoryNode(relativePath string) (int, *custodyExpectedNode, error) {
	relativePath, err := cleanCustodyRelative(relativePath, true)
	if err != nil {
		return -1, nil, err
	}
	if err := custody.verifyVisibleRootIdentity(); err != nil {
		return -1, nil, err
	}
	if custody.expectedRoot == nil || !custody.expectedRoot.isDirectory() {
		return -1, nil, fmt.Errorf("staging custody expected tree is unavailable")
	}
	currentFD, err := platformOpenAtNoFollow(custody.rootFD, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
	if err != nil {
		return -1, nil, err
	}
	var rootStat unix.Stat_t
	if err := unix.Fstat(currentFD, &rootStat); err != nil {
		_ = unix.Close(currentFD)
		return -1, nil, err
	}
	if !sameCustodyObject(custody.expectedRoot.identity, custodyIdentityFromStat(rootStat)) {
		logStageMismatch(".", custody.rootName, custody.expectedRoot.identity, custodyIdentityFromStat(rootStat), custody.owner)
		_ = unix.Close(currentFD)
		return -1, nil, fmt.Errorf("staging root expected identity changed")
	}
	if relativePath == "" {
		return currentFD, custody.expectedRoot, nil
	}
	currentNode := custody.expectedRoot
	folder := custody.rootName
	for _, component := range strings.Split(relativePath, "/") {
		expected, known := currentNode.children[component]
		if !known || !expected.isDirectory() {
			_ = unix.Close(currentFD)
			return -1, nil, fmt.Errorf("staging directory was not created by this claim")
		}
		nextFD, err := platformOpenAtNoFollow(currentFD, component, unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
		if err != nil {
			logStageRefusal(folder, component, stageOpenProblem(currentFD, component, err, unix.S_IFDIR, custody.owner, custody.rootIdentity.Device))
			_ = unix.Close(currentFD)
			return -1, nil, err
		}
		var stat unix.Stat_t
		if err := unix.Fstat(nextFD, &stat); err != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(currentFD)
			return -1, nil, err
		}
		applyStagingStatForTest(folder, component, &stat)
		if !sameCustodyObject(expected.identity, custodyIdentityFromStat(stat)) {
			logStageMismatch(folder, component, expected.identity, custodyIdentityFromStat(stat), custody.owner)
			_ = unix.Close(nextFD)
			_ = unix.Close(currentFD)
			return -1, nil, fmt.Errorf("staging directory was replaced")
		}
		_ = unix.Close(currentFD)
		currentFD = nextFD
		currentNode = expected
		folder = folder + "/" + component
	}
	return currentFD, currentNode, nil
}

type custodyExpectedChild struct {
	name string
	node *custodyExpectedNode
}

// custodyHeldDirectory is one directory on the path from the claimed run root
// down to where the handoff validation is: its name in its parent, its path
// below the staging root, its open descriptor, its state when the validation
// entered it, and the directories in it that the validation has not entered
// yet.
type custodyHeldDirectory struct {
	custodyExpectedChild
	fd        int
	entered   unix.Stat_t
	remaining []custodyExpectedChild
	folder    string
}

// revalidateBeforeHandoff compares the whole staged tree with what this claim
// registered, and syncs every directory of it. The files were synced as they
// were written. The runtime can start the run after its host lost power, and
// must then find everything, not empty or missing inputs.
//
// It walks down from the claimed run root and opens every directory once, by
// its name in the parent it holds open, so its work grows with the number of
// staged files and folders and not with their depth. It holds one descriptor
// for each directory on the path it is on. It checks a directory when it enters
// it, and again when it has checked everything below it and synced it, so a
// change made in between is refused too. It stops at the next directory once
// ctx has ended.
func (custody *stagingCustody) revalidateBeforeHandoff(ctx context.Context) error {
	if beforeStagingHandoffValidationForTest != nil {
		beforeStagingHandoffValidationForTest(custody)
	}
	rootFD, rootNode, err := custody.openRegisteredDirectoryNode("")
	if err != nil {
		return err
	}
	root := custodyExpectedChild{name: custody.rootName, node: rootNode}
	path := []custodyHeldDirectory{{custodyExpectedChild: root, fd: rootFD, folder: custody.rootName}}
	defer func() {
		for _, directory := range path {
			_ = unix.Close(directory.fd)
		}
	}()
	if err := custody.revalidateDirectoryChildren(&path[0]); err != nil {
		return err
	}
	for len(path) != 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		last := len(path) - 1
		current := &path[last]
		if count := len(current.remaining); count != 0 {
			child := current.remaining[count-1]
			current.remaining = current.remaining[:count-1]
			childFD, err := custody.revalidateExpectedChildAt(current.fd, current.folder, child.name, child.node)
			if err != nil {
				return err
			}
			path = append(path, custodyHeldDirectory{custodyExpectedChild: child, fd: childFD, folder: current.folder + "/" + child.name})
			if err := custody.revalidateDirectoryChildren(&path[last+1]); err != nil {
				return err
			}
			continue
		}
		if err := custody.syncDirectory(current.fd); err != nil {
			return err
		}
		parentFD := custody.parentFD
		if last > 0 {
			parentFD = path[last-1].fd
		}
		if err := custody.revalidateFinishedDirectory(parentFD, current); err != nil {
			return err
		}
		path = path[:last]
		if err := unix.Close(current.fd); err != nil {
			return err
		}
	}
	if err := custody.syncDirectory(custody.parentFD); err != nil {
		return err
	}
	return custody.verifyVisibleRootIdentity()
}

// revalidateDirectoryChildren records the state of a directory the handoff
// validation has just opened, compares its entries with the expected ones,
// checks the files among them, and leaves the directories among them in
// directory.remaining.
func (custody *stagingCustody) revalidateDirectoryChildren(directory *custodyHeldDirectory) error {
	if !directory.node.isDirectory() {
		return fmt.Errorf("staging expected tree contains a non-directory traversal node")
	}
	objectFolder := stageParentFolder(directory.folder)
	if err := unix.Fstat(directory.fd, &directory.entered); err != nil {
		return err
	}
	applyStagingStatForTest(objectFolder, directory.name, &directory.entered)
	if !custody.validExpectedIdentity(directory.node.identity, custodyIdentityFromStat(directory.entered)) {
		logStageMismatch(objectFolder, directory.name, directory.node.identity, custodyIdentityFromStat(directory.entered), custody.owner)
		return fmt.Errorf("staging directory changed before handoff validation")
	}

	enumerationFD, err := platformOpenAtNoFollow(directory.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
	if err != nil {
		return err
	}
	var enumerationStat unix.Stat_t
	if err := unix.Fstat(enumerationFD, &enumerationStat); err != nil {
		_ = unix.Close(enumerationFD)
		return err
	}
	applyStagingStatForTest(objectFolder, directory.name, &enumerationStat)
	if !platformStatSnapshotStable(directory.entered, enumerationStat) ||
		!custody.validExpectedIdentity(directory.node.identity, custodyIdentityFromStat(enumerationStat)) {
		if !custody.validExpectedIdentity(directory.node.identity, custodyIdentityFromStat(enumerationStat)) {
			logStageMismatch(objectFolder, directory.name, directory.node.identity, custodyIdentityFromStat(enumerationStat), custody.owner)
		} else {
			logStageRefusal(objectFolder, directory.name, "the folder changed during the check")
		}
		_ = unix.Close(enumerationFD)
		return fmt.Errorf("staging directory changed before handoff validation")
	}
	stream := os.NewFile(uintptr(enumerationFD), "custody-directory")
	if stream == nil {
		_ = unix.Close(enumerationFD)
		return fmt.Errorf("open custody directory stream")
	}
	validationErr := validateExpectedDirectoryEntries(directory.folder, stream, directory.node.children, func(name string, expected *custodyExpectedNode) error {
		if expected.isDirectory() {
			directory.remaining = append(directory.remaining, custodyExpectedChild{name: name, node: expected})
			return nil
		}
		_, err := custody.revalidateExpectedChildAt(directory.fd, directory.folder, name, expected)
		return err
	})
	closeStreamErr := stream.Close()
	if validationErr != nil {
		return validationErr
	}
	return closeStreamErr
}

// revalidateFinishedDirectory checks a directory again after everything below
// it was checked: it has not changed since the validation entered it, and its
// name in the parent still leads to it.
func (custody *stagingCustody) revalidateFinishedDirectory(parentFD int, directory *custodyHeldDirectory) error {
	objectFolder := stageParentFolder(directory.folder)
	var finished unix.Stat_t
	if err := unix.Fstat(directory.fd, &finished); err != nil {
		return err
	}
	applyStagingStatForTest(objectFolder, directory.name, &finished)
	if !platformStatSnapshotStable(directory.entered, finished) ||
		!custody.validExpectedIdentity(directory.node.identity, custodyIdentityFromStat(finished)) {
		if !custody.validExpectedIdentity(directory.node.identity, custodyIdentityFromStat(finished)) {
			logStageMismatch(objectFolder, directory.name, directory.node.identity, custodyIdentityFromStat(finished), custody.owner)
		} else {
			logStageRefusal(objectFolder, directory.name, "the folder changed during the check")
		}
		return fmt.Errorf("staging directory changed during handoff validation")
	}
	var visible unix.Stat_t
	if err := unix.Fstatat(parentFD, directory.name, &visible, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		logStageRefusal(objectFolder, directory.name, stageLookupProblem(err))
		return err
	}
	applyStagingStatForTest(objectFolder, directory.name, &visible)
	if !sameCustodyObject(directory.node.identity, custodyIdentityFromStat(visible)) {
		logStageMismatch(objectFolder, directory.name, directory.node.identity, custodyIdentityFromStat(visible), custody.owner)
		return fmt.Errorf("staging directory was replaced during handoff validation")
	}
	return nil
}

type directoryEntryReader interface {
	ReadDir(int) ([]os.DirEntry, error)
}

func validateExpectedDirectoryEntries(folder string, reader directoryEntryReader,
	expectedChildren map[string]*custodyExpectedNode,
	validateExpected func(name string, expected *custodyExpectedNode) error) error {
	remaining := make(map[string]*custodyExpectedNode, len(expectedChildren))
	for name, expected := range expectedChildren {
		remaining[name] = expected
	}
	maximumObserved := len(expectedChildren) + 1
	observed := 0
	for {
		entries, readErr := reader.ReadDir(1)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		if len(entries) > 1 {
			return fmt.Errorf("staging directory enumeration exceeded its fixed batch")
		}
		if len(entries) == 0 {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return fmt.Errorf("staging directory enumeration made no progress")
		}

		observed++
		if observed > maximumObserved {
			logStageRefusal(folder, entries[0].Name(), "a name too many")
			return fmt.Errorf("staging directory contains an unexpected child")
		}
		name := entries[0].Name()
		if name == "." || name == ".." || !validCustodyComponent(name) {
			logStageRefusal(folder, name, "a malformed name")
			return fmt.Errorf("staging directory contains a malformed child name")
		}
		expected, known := expectedChildren[name]
		if !known {
			logStageRefusal(folder, name, "a name too many")
			return fmt.Errorf("staging directory contains an unexpected child")
		}
		if _, pending := remaining[name]; !pending {
			logStageRefusal(folder, name, "the same name twice")
			return fmt.Errorf("staging directory contains a duplicate child name")
		}
		delete(remaining, name)
		if err := validateExpected(name, expected); err != nil {
			return err
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if len(remaining) != 0 {
		missing := ""
		for name := range remaining {
			if missing == "" || name < missing {
				missing = name
			}
		}
		logStageRefusal(folder, missing, "missing")
		return fmt.Errorf("staging directory is missing an expected child")
	}
	return nil
}

func (custody *stagingCustody) revalidateExpectedChildAt(parentFD int, folder string, name string, expected *custodyExpectedNode) (int, error) {
	if expected == nil || (!custodyIdentityIsRegular(expected.identity) && !expected.isDirectory()) {
		return -1, fmt.Errorf("staging custody expected tree is incomplete")
	}
	var visibleBefore unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &visibleBefore, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		logStageRefusal(folder, name, stageLookupProblem(err))
		return -1, err
	}
	applyStagingStatForTest(folder, name, &visibleBefore)
	beforeIdentity := custodyIdentityFromStat(visibleBefore)
	if !custody.validExpectedIdentity(expected.identity, beforeIdentity) {
		logStageMismatch(folder, name, expected.identity, beforeIdentity, custody.owner)
		return -1, fmt.Errorf("staging object changed before handoff")
	}
	flags := unix.O_RDONLY
	if expected.isDirectory() {
		flags |= unix.O_DIRECTORY
	}
	objectFD, err := platformOpenAtNoFollow(parentFD, name, flags, 0, true)
	if err != nil {
		logStageRefusal(folder, name, stageOpenProblem(parentFD, name, err, expected.identity.Mode&unix.S_IFMT, custody.owner, custody.rootIdentity.Device))
		return -1, err
	}
	keepOpen := false
	defer func() {
		if !keepOpen {
			_ = unix.Close(objectFD)
		}
	}()
	var opened unix.Stat_t
	if err := unix.Fstat(objectFD, &opened); err != nil {
		logStageRefusal(folder, name, stageLookupProblem(err))
		return -1, err
	}
	applyStagingStatForTest(folder, name, &opened)
	openedIdentity := custodyIdentityFromStat(opened)
	if !custody.validExpectedIdentity(expected.identity, openedIdentity) || !sameCustodyObject(beforeIdentity, openedIdentity) {
		logStageMismatch(folder, name, expected.identity, openedIdentity, custody.owner)
		return -1, fmt.Errorf("staging object changed before handoff")
	}
	var visibleAfter unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &visibleAfter, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		logStageRefusal(folder, name, stageLookupProblem(err))
		return -1, err
	}
	applyStagingStatForTest(folder, name, &visibleAfter)
	afterIdentity := custodyIdentityFromStat(visibleAfter)
	if !custody.validExpectedIdentity(expected.identity, afterIdentity) || !sameCustodyObject(openedIdentity, afterIdentity) {
		logStageMismatch(folder, name, expected.identity, afterIdentity, custody.owner)
		return -1, fmt.Errorf("staging object changed before handoff")
	}
	if expected.isDirectory() {
		keepOpen = true
		return objectFD, nil
	}
	return -1, nil
}

func (custody *stagingCustody) validExpectedIdentity(expected custodyIdentity, observed custodyIdentity) bool {
	if !sameCustodyObject(expected, observed) ||
		observed.Device != custody.rootIdentity.Device ||
		observed.UID != custody.owner.UID ||
		observed.GID != custody.owner.GID ||
		!sameCustodyRecordedMode(expected.Mode, observed.Mode) {
		return false
	}
	if custodyIdentityIsRegular(expected) {
		return custodyIdentityIsRegular(observed) && observed.Links == 1
	}
	if custodyIdentityIsDirectory(expected) {
		return custodyIdentityIsDirectory(observed) && observed.Links >= 1
	}
	return false
}

func (custody *stagingCustody) verifyRootIdentity() error {
	if custody == nil || custody.rootFD < 0 {
		return fmt.Errorf("staging custody is closed")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(custody.rootFD, &stat); err != nil {
		return err
	}
	applyStagingStatForTest(".", custody.rootName, &stat)
	identity := custodyIdentityFromStat(stat)
	if !sameCustodyObject(custody.rootIdentity, identity) ||
		identity.Links < 1 ||
		identity.Device != custody.parentIdentity.Device ||
		identity.UID != custody.owner.UID ||
		identity.GID != custody.owner.GID ||
		!sameCustodyRecordedMode(custody.rootIdentity.Mode, identity.Mode) {
		logStageRefusal(".", custody.rootName, describeStageObject(identity, unix.S_IFDIR, custody.owner,
			custody.parentIdentity.Device, true, true, custody.rootIdentity.Mode&0o7777))
		return fmt.Errorf("held staging root identity changed")
	}
	return nil
}

func (custody *stagingCustody) verifyVisibleRootIdentity() error {
	if err := custody.verifyRootIdentity(); err != nil {
		return err
	}
	if custody.stagingRoot == nil {
		return fmt.Errorf("staging root qualification is unavailable")
	}
	if err := custody.stagingRoot.verifyVisible(); err != nil {
		return err
	}
	var parentStat unix.Stat_t
	if err := unix.Fstat(custody.parentFD, &parentStat); err != nil {
		return err
	}
	if !sameCustodyObject(custody.parentIdentity, custodyIdentityFromStat(parentStat)) {
		return fmt.Errorf("held staging parent identity changed")
	}
	var visibleStat unix.Stat_t
	if err := unix.Fstatat(custody.parentFD, custody.rootName, &visibleStat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		logStageRefusal(".", custody.rootName, stageLookupProblem(err))
		return err
	}
	applyStagingStatForTest(".", custody.rootName, &visibleStat)
	if !sameCustodyObject(custody.rootIdentity, custodyIdentityFromStat(visibleStat)) {
		logStageMismatch(".", custody.rootName, custody.rootIdentity, custodyIdentityFromStat(visibleStat), custody.owner)
		return fmt.Errorf("visible staging root no longer names the held root")
	}
	return nil
}

func (custody *stagingCustody) close() error {
	if custody == nil {
		return nil
	}
	var errs []error
	if custody.rootFD >= 0 {
		errs = append(errs, unix.Close(custody.rootFD))
		custody.rootFD = -1
	}
	if custody.stagingRoot != nil {
		errs = append(errs, custody.stagingRoot.close())
		custody.stagingRoot = nil
		custody.parentFD = -1
	}
	return errors.Join(errs...)
}

// readDirectoryEntries retains the existing deterministic result-packaging
// traversal. Expected-tree handoff validation does not call this helper; its
// separate ledger-bounded stream above never materializes observed entries.
// It stops reading a folder with more than limit entries and returns
// errResultTooLarge. It opens the folder again rather than duplicating
// directoryFD, because a duplicate shares the position in the folder: a second
// reading would start at the end of the first and find nothing.
func readDirectoryEntries(directoryFD int, limit int) ([]os.DirEntry, error) {
	readFD, err := platformOpenAtNoFollow(directoryFD, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0, true)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(readFD), "result-directory")
	if file == nil {
		_ = unix.Close(readFD)
		return nil, fmt.Errorf("open result directory stream")
	}
	var entries []os.DirEntry
	for {
		batch, readErr := file.ReadDir(64)
		entries = append(entries, batch...)
		if len(entries) > limit {
			_ = file.Close()
			return nil, errResultTooLarge
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = file.Close()
			return nil, readErr
		}
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i int, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

func readStableRegularFileAt(parentFD int, name string, limit int64, expectedDevice uint64) ([]byte, custodyIdentity, error) {
	return readStableRegularFileAtWithHook(parentFD, name, limit, expectedDevice, nil)
}

func readStableRegularFileAtWithHook(parentFD int, name string, limit int64, expectedDevice uint64, afterSourceOpen func()) ([]byte, custodyIdentity, error) {
	var preOpen unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &preOpen, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, custodyIdentity{}, err
	}
	preOpenIdentity := custodyIdentityFromStat(preOpen)
	if !custodyIdentityIsRegular(preOpenIdentity) || preOpenIdentity.Links != 1 || (expectedDevice != 0 && preOpenIdentity.Device != expectedDevice) || preOpen.Size < 0 || preOpen.Size > limit {
		return nil, custodyIdentity{}, fmt.Errorf("source is not a bounded regular single-link file")
	}
	fd, err := platformOpenAtNoFollow(parentFD, name, unix.O_RDONLY, 0, expectedDevice != 0)
	if err != nil {
		return nil, custodyIdentity{}, err
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return nil, custodyIdentity{}, fmt.Errorf("open stable source")
	}
	defer file.Close()
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return nil, custodyIdentity{}, err
	}
	identity := custodyIdentityFromStat(before)
	if !sameCustodyObject(preOpenIdentity, identity) || !custodyIdentityIsRegular(identity) || identity.Links != 1 || (expectedDevice != 0 && identity.Device != expectedDevice) || before.Size < 0 || before.Size > limit {
		return nil, custodyIdentity{}, fmt.Errorf("source is not a bounded regular single-link file")
	}
	if afterSourceOpen != nil {
		afterSourceOpen()
	}
	payload, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	if readErr != nil {
		return nil, custodyIdentity{}, readErr
	}
	if int64(len(payload)) > limit || int64(len(payload)) != before.Size {
		return nil, custodyIdentity{}, fmt.Errorf("source size changed during capture")
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return nil, custodyIdentity{}, err
	}
	if !platformStatSnapshotStable(before, after) {
		return nil, custodyIdentity{}, fmt.Errorf("source identity changed during capture")
	}
	var visible unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &visible, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, custodyIdentity{}, fmt.Errorf("source path changed during capture: %w", err)
	}
	if !sameCustodyObject(identity, custodyIdentityFromStat(visible)) {
		return nil, custodyIdentity{}, fmt.Errorf("source path changed during capture")
	}
	return payload, identity, nil
}

func captureStableRegularFile(path string, limit int64) ([]byte, error) {
	return captureStableRegularFileWithHook(path, limit, nil)
}

// captureTrustedFile is captureStableRegularFile for a file that ES trusts
// and reads again for each run: it holds the path to the parent-folder rule
// at each read as at the start. In a folder with the sticky bit anyone can
// make a file again once it is gone. The path is judged while the file is
// open, before the capture makes sure that the path still names that file.
// path is one of esconfig.Config.TrustedPaths. The log names the setting and
// not the path, like every other cause of a refused submit.
func captureTrustedFile(path pathtrust.Path, limit int64) ([]byte, error) {
	return captureTrustedFileWithHook(path, limit, func() {})
}

func captureTrustedFileWithHook(path pathtrust.Path, limit int64, afterOpen func()) ([]byte, error) {
	var refusal error
	content, err := captureStableRegularFileWithHook(path.Value, limit, func() {
		afterOpen()
		refusal = pathtrust.Service("ES").Check(path)
	})
	if refusal != nil {
		log.Printf("es submit refused: %s no longer passes ES's check of the paths it trusts; restart ES to see what is wrong", path.Name)
		return nil, refusal
	}
	return content, err
}

func captureStableRegularFileWithHook(path string, limit int64, afterOpen func()) ([]byte, error) {
	parent, name, err := openQualifiedFileParent(path)
	if err != nil {
		return nil, err
	}
	defer parent.close()
	if err := parent.verifyVisible(); err != nil {
		return nil, err
	}
	payload, _, err := readStableRegularFileAtWithHook(parent.fd, name, limit, 0, afterOpen)
	if err != nil {
		return nil, err
	}
	reopenedParent, err := openQualifiedDirectory(filepath.Dir(filepath.Clean(path)), false, 0)
	if err != nil {
		return nil, fmt.Errorf("source ancestry changed during capture: %w", err)
	}
	defer reopenedParent.close()
	if !sameCustodyObject(parent.identity, reopenedParent.identity) {
		return nil, fmt.Errorf("source ancestry changed during capture")
	}
	if err := parent.verifyVisible(); err != nil {
		return nil, fmt.Errorf("source ancestry changed during capture: %w", err)
	}
	return payload, nil
}

func validateBoundedRegularFile(path string, limit int64) error {
	parent, name, err := openQualifiedFileParent(path)
	if err != nil {
		return err
	}
	defer parent.close()
	if err := parent.verifyVisible(); err != nil {
		return err
	}
	var visible unix.Stat_t
	if err := unix.Fstatat(parent.fd, name, &visible, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	visibleIdentity := custodyIdentityFromStat(visible)
	if !custodyIdentityIsRegular(visibleIdentity) || visibleIdentity.Links != 1 || visible.Size < 0 || visible.Size > limit {
		return fmt.Errorf("path must be a bounded regular file with one link")
	}
	fd, err := platformOpenAtNoFollow(parent.fd, name, unix.O_RDONLY, 0, false)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	identity := custodyIdentityFromStat(stat)
	if !sameCustodyObject(visibleIdentity, identity) || !custodyIdentityIsRegular(identity) || identity.Links != 1 || stat.Size < 0 || stat.Size > limit {
		return fmt.Errorf("path must be a bounded regular file with one link")
	}
	return nil
}

func openQualifiedFileParent(path string) (*qualifiedDirectory, string, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if !filepath.IsAbs(cleanPath) || cleanPath == string(os.PathSeparator) {
		return nil, "", fmt.Errorf("source path must be absolute")
	}
	name := filepath.Base(cleanPath)
	if !validCustodyComponent(name) {
		return nil, "", fmt.Errorf("source path has an invalid leaf")
	}
	parent, err := openQualifiedDirectory(filepath.Dir(cleanPath), false, 0)
	if err != nil {
		return nil, "", err
	}
	return parent, name, nil
}

func writeAllDescriptor(fd int, content []byte) error {
	for len(content) > 0 {
		written, err := unix.Write(fd, content)
		if err != nil {
			return err
		}
		if written <= 0 {
			return io.ErrShortWrite
		}
		content = content[written:]
	}
	return nil
}

func randomCustodyToken() (string, error) {
	bytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func pathDir(path string) string {
	index := strings.LastIndexByte(path, '/')
	if index < 0 {
		return ""
	}
	return path[:index]
}

func pathBase(path string) string {
	index := strings.LastIndexByte(path, '/')
	if index < 0 {
		return path
	}
	return path[index+1:]
}

func probeStagingCustodyCapabilities(stagingRootPath string, owner executionPlatformStateOwner) (resultErr error) {
	token, err := randomCustodyToken()
	if err != nil {
		return err
	}
	runID := ".execution-substrate-capability-probe-" + token
	stagingRoot, err := openQualifiedDirectory(stagingRootPath, false, 0)
	if err != nil {
		return fmt.Errorf("staging custody capability probe qualify: %w", err)
	}
	custody, err := claimStagingCustodyFromQualifiedRoot(stagingRoot, runID, owner)
	if err != nil {
		return fmt.Errorf("staging custody capability probe claim: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, custody.close()) }()

	collision := runID + "-collision"
	if err := unix.Mkdirat(custody.parentFD, collision, 0o700); err != nil {
		return err
	}
	if err := platformRenameNoReplace(custody.parentFD, runID, custody.parentFD, collision); err == nil {
		return fmt.Errorf("no-replace rename unexpectedly replaced a destination")
	}

	symlinkName := runID + "-symlink"
	if err := unix.Symlinkat(".", custody.parentFD, symlinkName); err != nil {
		return err
	}
	if fd, err := platformOpenAtNoFollow(custody.parentFD, symlinkName, unix.O_RDONLY|unix.O_DIRECTORY, 0, true); err == nil {
		_ = unix.Close(fd)
		return fmt.Errorf("no-follow open unexpectedly accepted a symbolic link")
	}
	return nil
}

type operationalStageEntry struct {
	path      string
	directory bool
	mode      uint32
	bytes     []byte
}

// qualifyOperationalStageParent compares the staging parent, held and visible,
// with the domain's anchor by object, mode and owner. The parent is shared:
// its link count, size and times change whenever another run is staged, so
// they are no evidence about this one.
func qualifyOperationalStageParent(d *qualifiedDirectory, anchor custodyIdentity, owner executionPlatformStateOwner) error {
	var held, visible unix.Stat_t
	if d == nil || d.verifyVisible() != nil || unix.Fstat(d.fd, &held) != nil ||
		unix.Fstatat(d.parentFD, d.leafName, &visible, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		!operationalStageParentIdentityMatches(custodyIdentityFromStat(held), anchor, owner) ||
		!operationalStageParentIdentityMatches(custodyIdentityFromStat(visible), anchor, owner) {
		return errPrivateReplayUnavailable
	}
	return nil
}

func operationalStageParentIdentityMatches(identity, anchor custodyIdentity, owner executionPlatformStateOwner) bool {
	return custodyIdentityIsDirectory(identity) && sameCustodyObject(anchor, identity) && identity.Mode&0o022 == 0 &&
		sameCustodyRecordedMode(identity.Mode, anchor.Mode) && identity.UID == owner.UID && identity.GID == owner.GID
}

// measureOperationalStage checks the held stage against its inputs and returns
// the preimage of the durable stage ref. The preimage holds what was staged,
// not which inodes hold it, so an attempt that takes the stage over, or has to
// make it again, measures the same ref. The stage of a keyed submit has no
// mounts: at most eight files and folders. The check goes on to its end even
// when the request has ended, because the keyed handoff decides itself what an
// ended request means for its claim.
func measureOperationalStage(c *stagingCustody, material resolvedExecutionMaterial, original [32]byte,
	run string, intent, project [32]byte, sync bool) ([]byte, error) {
	if c == nil || c.rootFD < 0 || run != c.runID || c.revalidateBeforeHandoff(context.Background()) != nil {
		return nil, errPrivateReplayUnavailable
	}
	entries := []operationalStageEntry{
		{path: "payload", directory: true, mode: 0o750},
		{path: "payload/artifact.tar.gz", mode: 0o600, bytes: material.payloadBytes},
		{path: "run", directory: true, mode: 0o750},
		{path: "run/platform", directory: true, mode: 0o750},
		{path: "run/platform/es-runtime-support", mode: 0o750, bytes: material.runtimeSupportBytes},
		{path: "run/result", directory: true, mode: 0o750},
	}
	if len(material.trust.vaultCACertBytes) > 0 && len(material.trust.workloadTLSBundleBytes) > 0 {
		entries = append(entries,
			operationalStageEntry{path: "run/platform/workload-vault-ca.pem", mode: 0o640, bytes: material.trust.vaultCACertBytes},
			operationalStageEntry{path: "run/platform/workload-ca-bundle.pem", mode: 0o640, bytes: material.trust.workloadTLSBundleBytes})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].path < entries[j].path })
	var root unix.Stat_t
	if qualifyOperationalStageParent(c.stagingRoot, c.parentIdentity, c.owner) != nil || unix.Fstat(c.rootFD, &root) != nil {
		return nil, errPrivateReplayUnavailable
	}
	if uint32(root.Mode)&0o7777 != 0o750 {
		logStageRefusal(".", c.runID, describeStageObject(custodyIdentityFromStat(root), unix.S_IFDIR, c.owner,
			c.parentIdentity.Device, true, true, uint32(stableStageDirMode)))
		return nil, errPrivateReplayUnavailable
	}
	if sync && (unix.Fsync(c.rootFD) != nil || unix.Fsync(c.parentFD) != nil) {
		return nil, errPrivateReplayUnavailable
	}
	out := append([]byte("ESOHSTG2"), original[:]...)
	out = operationalFrame(out, []byte(run))
	out = append(out, intent[:]...)
	out = append(out, project[:]...)
	out = appendOperationalStageMetadata(out, custodyIdentityFromStat(root), true)
	out = binary.BigEndian.AppendUint16(out, uint16(len(entries)))
	total := 0
	for _, entry := range entries {
		out = operationalFrame(out, []byte(entry.path))
		identity, digest, err := c.operationalStageEntry(entry, sync)
		total += len(entry.bytes)
		if err != nil || total > 1048576 {
			return nil, errPrivateReplayUnavailable
		}
		out = appendOperationalStageMetadata(out, identity, entry.directory)
		out = binary.BigEndian.AppendUint64(out, uint64(len(entry.bytes)))
		out = append(out, digest[:]...)
	}
	var finalRoot unix.Stat_t
	if c.revalidateBeforeHandoff(context.Background()) != nil {
		return nil, errPrivateReplayUnavailable
	}
	if qualifyOperationalStageParent(c.stagingRoot, c.parentIdentity, c.owner) != nil || unix.Fstat(c.rootFD, &finalRoot) != nil {
		return nil, errPrivateReplayUnavailable
	}
	if !platformStatSnapshotStable(root, finalRoot) {
		observed := custodyIdentityFromStat(finalRoot)
		if !custodyIdentityIsDirectory(observed) || observed.Device != c.rootIdentity.Device ||
			observed.UID != c.owner.UID || observed.GID != c.owner.GID ||
			observed.Mode&0o7777 != uint32(stableStageDirMode) {
			logStageRefusal(".", c.runID, describeStageObject(observed, unix.S_IFDIR, c.owner,
				c.parentIdentity.Device, true, true, uint32(stableStageDirMode)))
		} else {
			logStageRefusal(".", c.runID, "the folder changed during the check")
		}
		return nil, errPrivateReplayUnavailable
	}
	return out, nil
}

func (c *stagingCustody) operationalStageEntry(entry operationalStageEntry, sync bool) (custodyIdentity, [32]byte, error) {
	fail := func() (custodyIdentity, [32]byte, error) {
		return custodyIdentity{}, [32]byte{}, errPrivateReplayUnavailable
	}
	folder := stageFolderBelowRoot(c.runID, pathDir(entry.path))
	name := pathBase(entry.path)
	var digest [32]byte
	var identity custodyIdentity
	if entry.directory {
		fd, err := c.openRegisteredDirectory(entry.path)
		if err != nil {
			return fail()
		}
		var info unix.Stat_t
		statErr := unix.Fstat(fd, &info)
		if statErr == nil {
			applyStagingStatForTest(folder, name, &info)
		}
		var syncErr error
		if sync {
			syncErr = unix.Fsync(fd)
		}
		if unix.Close(fd) != nil || statErr != nil || syncErr != nil {
			return fail()
		}
		identity = custodyIdentityFromStat(info)
		if !custodyIdentityIsDirectory(identity) {
			logStageRefusal(folder, name, describeStageObject(identity, unix.S_IFDIR, c.owner, c.rootIdentity.Device, true, true, entry.mode))
			return fail()
		}
	} else {
		if len(entry.bytes) > 262144 {
			return fail()
		}
		fd, err := c.openRegisteredDirectory(pathDir(entry.path))
		if err != nil {
			return fail()
		}
		actual, current, err := readStableRegularFileAt(fd, pathBase(entry.path), 262144, c.rootIdentity.Device)
		var problem string
		if err != nil || !bytes.Equal(actual, entry.bytes) {
			if err == nil {
				problem = "its content changed"
			} else if observed, ok := stageObjectAt(fd, pathBase(entry.path)); ok {
				problem = describeStageObject(observed, unix.S_IFREG, c.owner, c.rootIdentity.Device, true, true, entry.mode)
				if problem == "another object in its place" {
					problem = "it changed during the check"
				}
			} else {
				problem = stageLookupProblem(err)
			}
		}
		closeErr := unix.Close(fd)
		if err != nil || closeErr != nil || !bytes.Equal(actual, entry.bytes) {
			if err != nil || !bytes.Equal(actual, entry.bytes) {
				logStageRefusal(folder, name, problem)
			}
			return fail()
		}
		identity = current
		digest = sha256.Sum256(actual)
	}
	if identity.Mode&0o7777 != entry.mode || identity.Device != c.rootIdentity.Device || identity.UID != c.owner.UID || identity.GID != c.owner.GID {
		wantType := uint32(unix.S_IFREG)
		if entry.directory {
			wantType = unix.S_IFDIR
		}
		logStageRefusal(folder, name, describeStageObject(identity, wantType, c.owner, c.rootIdentity.Device, true, true, entry.mode))
		return fail()
	}
	return identity, digest, nil
}

func appendOperationalStageMetadata(out []byte, identity custodyIdentity, directory bool) []byte {
	tag := byte(2)
	if directory {
		tag = 1
	}
	out = append(out, tag)
	out = binary.BigEndian.AppendUint32(out, uint32(identity.UID))
	out = binary.BigEndian.AppendUint32(out, uint32(identity.GID))
	return binary.BigEndian.AppendUint32(out, identity.Mode&0o7777)
}
