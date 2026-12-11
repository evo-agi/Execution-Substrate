package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

// ARS answers a write with success only once what it wrote survives a crash
// or a power loss: a blob upload once the blob's bytes and every directory
// entry from its shard directory up to the storage root are on stable
// storage, a registration once the new index and the index directory's entry
// for it are. A renamed file is not enough, because the kernel may keep both
// the file's bytes and the rename in memory for many seconds, so a power loss
// can leave an empty or missing blob behind an index entry that names it.
//
// A sync that succeeds only proves what was still waiting to be written when
// it ran. After a failed sync Linux may drop the pages it could not write and
// report the error once, so a later sync of the same file or directory can
// succeed although the data never reached the disk. ARS therefore never syncs
// a file it did not just write: when it needs a stored blob or the index on
// stable storage, it writes a new file and renames it into place again. And
// after the first failed sync it refuses every later write until the host has
// rebooted, because a directory above the one it renamed into may hold what
// that sync failed to write, and only a reboot drops the kernel's copy of it.
// A marker file with the host's boot ID carries the refusal over a restart of
// ARS in the same boot (OpenSyncFailureMarkers).
//
// WriteFileAtomically and the marker code below are the only ARS code that
// creates, writes or renames a file; durable_guard_test.go in this package
// holds that rule.

// syncFile asks the kernel to put an open file's or directory's content and
// metadata on stable storage. It is the one call that does, so tests replace
// it to see what ARS syncs and in which order. On macOS, os.File.Sync uses
// F_FULLFSYNC, which also flushes the drive's write cache.
var syncFile = (*os.File).Sync

// syncLock is held for every sync, and firstSyncFailure holds the failed sync
// that stopped this ARS process's writes. Because a sync starts only under
// the lock and only while no sync has failed, a write that returns nil ran
// all of its syncs before any sync of this process failed, even when writes
// run at once. markerDirs, also under syncLock, are the directories a failed
// sync is recorded in.
var (
	syncLock         sync.Mutex
	firstSyncFailure atomic.Pointer[failedSync]
	markerDirs       []string
)

type failedSync struct {
	err error
	// remove names marker files the operator removes after a reboot, because
	// ARS cannot see that the host rebooted (no boot ID). Empty when ARS can.
	remove []string
}

// EarlierSyncFailedError is the refusal of a write after a sync has failed,
// in this ARS process or in an earlier one since the host started.
type EarlierSyncFailedError struct {
	Err error
	// Remove names the marker files that only the operator can remove, on a
	// host where ARS cannot read a boot ID.
	Remove []string
}

func (e EarlierSyncFailedError) Error() string {
	if len(e.Remove) > 0 {
		return fmt.Sprintf("ARS stopped writing after a sync of its storage failed (%v); reboot the host, then remove %s and restart ARS", e.Err, strings.Join(e.Remove, " and "))
	}
	return fmt.Sprintf("ARS stopped writing after a sync of its storage failed (%v); reboot the host, then restart ARS", e.Err)
}

func (e EarlierSyncFailedError) Unwrap() error {
	return e.Err
}

// SyncFailure returns the refusal that every write of this ARS process now
// gets, or nil while no sync has failed. It does not wait for a sync that is
// running, so a health check can call it while the disk hangs.
func SyncFailure() error {
	if failed := firstSyncFailure.Load(); failed != nil {
		return EarlierSyncFailedError{Err: failed.err, Remove: failed.remove}
	}
	return nil
}

// syncOne syncs one open file or directory under syncLock, or refuses to once
// a sync has failed. The first failure is recorded in a marker in each of
// markerDirs and logged once, with the one thing the operator has to do.
func syncOne(file *os.File) error {
	syncLock.Lock()
	defer syncLock.Unlock()
	if err := SyncFailure(); err != nil {
		return err
	}
	if err := syncFile(file); err != nil {
		stopWrites(err)
		return err
	}
	return nil
}

// syncFailureMarkerName is the marker file a failed sync leaves in each
// directory ARS syncs up to, the storage root and the index directory.
const syncFailureMarkerName = ".ars-sync-failed"

// bootIDPath holds an ID the Linux kernel draws anew at every boot. Tests
// point it elsewhere.
var bootIDPath = "/proc/sys/kernel/random/boot_id"

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// currentBootID returns the host's boot ID, or "" when ARS cannot read one
// that has the kernel's form: then ARS cannot tell whether the host rebooted.
func currentBootID() string {
	data, err := os.ReadFile(bootIDPath)
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(data))
	if !bootIDPattern.MatchString(id) {
		return ""
	}
	return id
}

type syncFailureMarker struct {
	BootID string `json:"boot_id"`
	Error  string `json:"error"`
}

// stopWrites records the first failed sync, with syncLock held: every later
// sync and write of this process is refused, and a marker in each of
// markerDirs refuses them in a later ARS process until the host reboots. The
// marker is not synced: it only has to outlive this process, not a power
// loss, since a reboot clears the refusal anyway.
func stopWrites(err error) {
	bootID := currentBootID()
	payload, marshalErr := json.Marshal(syncFailureMarker{BootID: bootID, Error: err.Error()})
	failed := &failedSync{err: err}
	var unrecorded []string
	for _, dir := range markerDirs {
		path := filepath.Join(dir, syncFailureMarkerName)
		writeErr := marshalErr
		if writeErr == nil {
			writeErr = writeMarker(path, payload)
		}
		switch {
		case writeErr != nil:
			unrecorded = append(unrecorded, fmt.Sprintf("ARS could not record its stopped writes in %s (%v); reboot the host before ARS restarts", path, writeErr))
		case bootID == "":
			failed.remove = append(failed.remove, path)
		}
	}
	firstSyncFailure.Store(failed)
	log.Print(EarlierSyncFailedError{Err: err, Remove: failed.remove}.Error())
	for _, line := range unrecorded {
		log.Print(line)
	}
}

// writeMarker writes payload to path through a temporary file and a rename,
// so that a reader sees a whole marker or none.
func writeMarker(path string, payload []byte) error {
	tempFile, err := os.CreateTemp(filepath.Dir(path), syncFailureMarkerName+"-*")
	if err != nil {
		return err
	}
	tempPath := tempFile.Name()
	_, writeErr := tempFile.Write(payload)
	closeErr := tempFile.Close()
	if writeErr == nil {
		writeErr = closeErr
	}
	if writeErr == nil {
		writeErr = os.Rename(tempPath, path)
	}
	if writeErr != nil {
		_ = os.Remove(tempPath)
	}
	return writeErr
}

// OpenSyncFailureMarkers runs once at ARS startup, before any write, with
// every directory ARS syncs up to: the storage root and the index directory.
// A later failed sync leaves a marker in each. A marker that an earlier ARS
// process left starts this process with its writes stopped, unless it names
// another boot ID than the host's now: then the host rebooted since, which
// dropped whatever the kernel failed to write, so ARS removes the marker and
// writes again. A marker without a readable boot ID, or a host without one,
// keeps writes stopped until the operator removes the marker after a reboot.
func OpenSyncFailureMarkers(dirs ...string) error {
	syncLock.Lock()
	defer syncLock.Unlock()

	markerDirs = nil
	seen := map[string]bool{}
	for _, dir := range dirs {
		dir = filepath.Clean(dir)
		if !seen[dir] {
			seen[dir] = true
			markerDirs = append(markerDirs, dir)
		}
	}

	bootID := currentBootID()
	var stoppedBy []string
	var remove []string
	var stale []string
	for _, dir := range markerDirs {
		path := filepath.Join(dir, syncFailureMarkerName)
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		var marker syncFailureMarker
		switch {
		case err != nil:
			marker.Error = fmt.Sprintf("cannot read %s: %v", path, err)
		case json.Unmarshal(data, &marker) != nil:
			marker = syncFailureMarker{Error: fmt.Sprintf("%s is not a marker ARS wrote", path)}
		}
		switch {
		case bootID != "" && bootIDPattern.MatchString(marker.BootID) && marker.BootID != bootID:
			stale = append(stale, path)
		case bootID != "" && marker.BootID == bootID:
			stoppedBy = appendOnce(stoppedBy, marker.Error)
		default:
			stoppedBy = appendOnce(stoppedBy, marker.Error)
			remove = append(remove, path)
		}
	}

	for _, path := range stale {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s, which an ARS process left before the host rebooted: %w", path, err)
		}
	}
	if len(stoppedBy) == 0 {
		return nil
	}
	recordedBy := "an earlier ARS process since the host started"
	if len(remove) > 0 {
		recordedBy = "an earlier ARS process"
	}
	failed := &failedSync{
		err:    fmt.Errorf("recorded by %s: %s", recordedBy, strings.Join(stoppedBy, "; ")),
		remove: remove,
	}
	firstSyncFailure.Store(failed)
	log.Print(EarlierSyncFailedError{Err: failed.err, Remove: failed.remove}.Error())
	return nil
}

// WriteFileAtomically replaces path with a new file of mode 0600 that holds
// data. It writes data to a new file in path's directory whose name starts
// with tempPrefix, syncs that file, renames it over path, and then syncs
// every directory from path's directory up to and including syncRoot, which
// must be path's directory or one of its ancestors. Once it returns nil, the
// content and every name on the way to it survive a crash. When the file
// cannot be written or synced it removes the new file and leaves path as it
// was. When a directory cannot be synced, path already holds data but may not
// survive a crash; the caller reports a failure, and no later write of this
// process succeeds. Once a sync of this process has failed it refuses to
// write at all.
func WriteFileAtomically(path string, data []byte, tempPrefix string, syncRoot string) error {
	if err := SyncFailure(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := checkSyncRoot(dir, syncRoot); err != nil {
		return err
	}

	tempFile, err := os.CreateTemp(dir, tempPrefix+"*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tempPath := tempFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tempFile.Close()
			_ = os.Remove(tempPath)
		}
	}()

	if _, err := tempFile.Write(data); err != nil {
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tempFile.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temporary file: %w", err)
	}
	if err := syncOne(tempFile); err != nil {
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("rename temporary file into place: %w", err)
	}
	committed = true

	return syncDirectoriesUpTo(dir, syncRoot)
}

// syncDirectoriesUpTo syncs dir and then each parent of dir up to and
// including root, so that every directory entry on the way from root to dir
// is on stable storage. A directory is opened for reading to be synced, so
// ARS needs read permission on each of them.
func syncDirectoriesUpTo(dir string, root string) error {
	dir = filepath.Clean(dir)
	root = filepath.Clean(root)
	for {
		if err := syncDirectory(dir); err != nil {
			return err
		}
		if dir == root {
			return nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return fmt.Errorf("sync directories: %s is not below %s", dir, root)
		}
		dir = parent
	}
}

func syncDirectory(dir string) error {
	directory, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory %s to sync it: %w", dir, err)
	}
	syncErr := syncOne(directory)
	closeErr := directory.Close()
	if syncErr != nil {
		return fmt.Errorf("sync directory %s: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close directory %s: %w", dir, closeErr)
	}
	return nil
}

// checkSyncRoot refuses a syncRoot that is neither dir nor one of its
// ancestors, before anything is written, so that a wrong root cannot leave a
// renamed file whose directories were never synced.
func checkSyncRoot(dir string, syncRoot string) error {
	root := filepath.Clean(syncRoot)
	for current := filepath.Clean(dir); current != root; {
		parent := filepath.Dir(current)
		if parent == current {
			return fmt.Errorf("sync root %s is not %s or one of its ancestors", syncRoot, filepath.Clean(dir))
		}
		current = parent
	}
	return nil
}

// appendOnce appends value to values unless it is there already, so that
// the same failure recorded in two markers is named once.
func appendOnce(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
