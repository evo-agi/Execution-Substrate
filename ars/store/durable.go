package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf8"

	"execution-substrate/internal/pathtrust"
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
// A record with the host's boot ID carries the refusal over a restart of ARS
// in the same boot: first the runtime record, on a file system that only a
// reboot clears, then a marker file in the storage root and in the index
// directory (OpenSyncFailureRecords).
//
// WriteFileAtomically and the record code below are the only ARS code that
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
// run at once. runtimeRecord and markerDirs, also under syncLock, are where a
// failed sync is recorded: the runtime record, opened at startup, and the
// storage directories that get a marker file.
//
// pendingRegistration, also under syncLock, is the artifact digest whose
// registration an index write is putting on the disk (WriteIndexAtomically),
// from before that write syncs its new index until its last directory sync
// has succeeded. A sync that fails in between, in that write or in any other,
// records the digest with the failure: the index on disk may then hold the
// registration although ARS answers it with a failure. withheldRegistrations
// are the digests that the records which stopped this process's writes at
// startup name (WithheldRegistrations).
var (
	syncLock              sync.Mutex
	firstSyncFailure      atomic.Pointer[failedSync]
	runtimeRecord         *os.File
	runtimeRecordPath     string
	markerDirs            []string
	pendingRegistration   string
	withheldRegistrations []string
)

type failedSync struct {
	err error
	// remove names the files the operator removes after a reboot, because
	// ARS cannot see that the host rebooted (no boot ID). Empty when ARS can.
	remove []string
}

// EarlierSyncFailedError is the refusal of a write after a sync has failed,
// in this ARS process or in an earlier one since the host started.
type EarlierSyncFailedError struct {
	Err error
	// Remove names the files that only the operator can remove, on a host
	// where ARS cannot read a boot ID.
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

// WithheldRegistrations returns the artifact digests that the records which
// keep this process's writes stopped name: an earlier ARS process in this
// boot was putting their registration on the disk when its sync failed, and
// answered it with a failure, but the index it renamed into place may hold
// it. An ARS whose writes are stopped cannot write that index again, so it
// serves the index without them. Empty while writes are not stopped.
func WithheldRegistrations() []string {
	syncLock.Lock()
	defer syncLock.Unlock()
	return append([]string(nil), withheldRegistrations...)
}

// syncOne syncs one open file or directory under syncLock, or refuses to once
// a sync has failed. The first failure is recorded and logged once, with the
// one thing the operator has to do (stopWrites). confirmsRegistration marks
// the last sync of an index write: once it succeeds the registration is on
// the disk, so it clears pendingRegistration in the same hold of the lock,
// before any later failure could record it.
func syncOne(file *os.File, confirmsRegistration bool) error {
	syncLock.Lock()
	defer syncLock.Unlock()
	if err := SyncFailure(); err != nil {
		return err
	}
	if err := syncFile(file); err != nil {
		stopWrites(err)
		return err
	}
	if confirmsRegistration {
		pendingRegistration = ""
	}
	return nil
}

// setPendingRegistration sets pendingRegistration under syncLock.
func setPendingRegistration(artifactDigest string) {
	syncLock.Lock()
	defer syncLock.Unlock()
	pendingRegistration = artifactDigest
}

// runtimeRecordName is the file in the runtime directory (storage.runtime_dir)
// where ARS records a failed sync first. The directory is meant to be on a
// memory file system that only a reboot clears, such as /run on Linux, so the
// record does not depend on the storage whose sync failed. ARS fills the
// record with runtimeRecordSize spaces when it starts, keeps it open, and
// after a failed sync overwrites it in place with a marker padded to the same
// size: that write needs no new directory entry and no permission on the
// directory, and on a memory file system no new block. The record must be a
// regular file that ARS opens without following a symbolic link: a link, to
// /dev/null for example, would take a failure without holding it for a later
// start. Neither the directory nor the record may be writable by group or
// others, and both must belong to root or to ARS's user: another account that
// could write either could clear a recorded failure, and ARS would write again
// after a restart in the same boot. The directory's owner and the directories
// above are checked with ARS's other paths (ars/config, TrustedPaths).
const (
	runtimeRecordName = "ars-sync-state"
	runtimeRecordSize = 4096
)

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

// syncFailureMarker is what each record of a failed sync holds: the boot,
// the error and, when an index write was under way, the artifact digest
// whose registration it was putting on the disk.
type syncFailureMarker struct {
	BootID             string `json:"boot_id"`
	Error              string `json:"error"`
	FailedRegistration string `json:"failed_registration,omitempty"`
}

// stopWrites records the first failed sync, with syncLock held: every later
// sync and write of this process is refused, and the runtime record, then a
// marker in each of markerDirs, refuses them in a later ARS process until the
// host reboots. Nothing is synced: the records only have to outlive this
// process, not a power loss, since a reboot clears the refusal anyway. A
// place that cannot be written is logged on a line of its own; the process
// keeps its writes stopped whatever was recorded.
func stopWrites(err error) {
	bootID := currentBootID()
	marker := syncFailureMarker{BootID: bootID, Error: err.Error(), FailedRegistration: pendingRegistration}
	failed := &failedSync{err: err}
	var unrecorded []string
	recorded := func(path string, writeErr error) {
		switch {
		case writeErr != nil:
			unrecorded = append(unrecorded, fmt.Sprintf("ARS could not record its stopped writes in %s (%v); reboot the host before ARS restarts", path, writeErr))
		case bootID == "":
			failed.remove = append(failed.remove, path)
		}
	}
	if runtimeRecord != nil {
		recorded(runtimeRecordPath, writeRuntimeRecord(runtimeRecord, runtimeRecordPath, runtimeRecordPage(marker)))
	}
	payload, marshalErr := json.Marshal(marker)
	for _, dir := range markerDirs {
		path := filepath.Join(dir, syncFailureMarkerName)
		writeErr := marshalErr
		if writeErr == nil {
			writeErr = writeMarkerFile(path, payload)
		}
		recorded(path, writeErr)
	}
	firstSyncFailure.Store(failed)
	log.Print(EarlierSyncFailedError{Err: err, Remove: failed.remove}.Error())
	for _, line := range unrecorded {
		log.Print(line)
	}
}

// runtimeRecordPage returns the runtime record that holds marker: its JSON
// padded with spaces to runtimeRecordSize. Where the whole would not fit, the
// error is cut to its longest start, at a character boundary, that does; the
// boot ID and the failed registration are kept whole. A record of spaces
// only holds no failure; any marker, even one whose error was cut to
// nothing, holds one.
func runtimeRecordPage(marker syncFailureMarker) []byte {
	encode := func(errorLength int) []byte {
		for errorLength > 0 && errorLength < len(marker.Error) && !utf8.RuneStart(marker.Error[errorLength]) {
			errorLength--
		}
		payload, _ := json.Marshal(syncFailureMarker{BootID: marker.BootID, Error: marker.Error[:errorLength], FailedRegistration: marker.FailedRegistration})
		return payload
	}
	payload := encode(len(marker.Error))
	if len(payload) > runtimeRecordSize {
		// fits holds a length whose encoding fits, tooLong one whose does not.
		fits, tooLong := 0, len(marker.Error)
		for tooLong-fits > 1 {
			middle := (fits + tooLong) / 2
			if len(encode(middle)) <= runtimeRecordSize {
				fits = middle
			} else {
				tooLong = middle
			}
		}
		payload = encode(fits)
	}
	page := bytes.Repeat([]byte{' '}, runtimeRecordSize)
	copy(page, payload)
	return page
}

// writeRuntimeRecord overwrites the open runtime record with page and checks
// that path still names it, so that a later ARS process finds what it holds.
func writeRuntimeRecord(record *os.File, path string, page []byte) error {
	if _, err := record.WriteAt(page, 0); err != nil {
		return err
	}
	opened, err := record.Stat()
	if err != nil {
		return err
	}
	named, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(opened, named) {
		return fmt.Errorf("%s names another file now", path)
	}
	return nil
}

// statRuntimeRecord and readRuntimeRecordAt look at the runtime record at
// startup; tests replace them to see a call that fails, which an open regular
// file gives only on a failing device.
var (
	statRuntimeRecord   = (*os.File).Stat
	readRuntimeRecordAt = func(record *os.File, data []byte) (int, error) {
		return record.ReadAt(data, 0)
	}
)

// writeMarkerFile is writeMarker; tests replace it to see what the runtime
// record holds when the markers are written.
var writeMarkerFile = writeMarker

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

// decodeMarker returns the marker that data holds, or, when data is not a
// marker ARS wrote, one without a boot ID whose error says so.
func decodeMarker(path string, data []byte) syncFailureMarker {
	var marker syncFailureMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		return syncFailureMarker{Error: fmt.Sprintf("%s is not a marker ARS wrote", path)}
	}
	return marker
}

// OpenSyncFailureRecords runs once at ARS startup, before any write, with the
// runtime directory and every directory ARS syncs up to: the storage root and
// the index directory. It opens the runtime record, creating it when it is
// missing, and keeps it open for a later failed sync; ARS does not start when
// it cannot (the error says why). A failed sync that an earlier ARS process
// recorded, in the runtime record or in a marker, starts this process with
// its writes stopped, unless it names another boot ID than the host's now:
// then the host rebooted since, which dropped whatever the kernel failed to
// write, so ARS clears it and writes again. A record without a readable boot
// ID, or a host without one, keeps writes stopped until the operator removes
// the record after a reboot. The stop is in place before any error returns.
// The failed registrations that the stopping records name are withheld from
// reads (WithheldRegistrations); after a reboot ARS serves what the disk
// holds, since what a failed sync did not write is unknown.
func OpenSyncFailureRecords(runtimeDir string, storageDirs ...string) error {
	syncLock.Lock()
	defer syncLock.Unlock()

	if runtimeRecord != nil {
		_ = runtimeRecord.Close()
		runtimeRecord, runtimeRecordPath = nil, ""
	}
	markerDirs = nil
	withheldRegistrations = nil
	seen := map[string]bool{}
	for _, dir := range storageDirs {
		dir = filepath.Clean(dir)
		if !seen[dir] {
			seen[dir] = true
			markerDirs = append(markerDirs, dir)
		}
	}
	if strings.TrimSpace(runtimeDir) == "" {
		return fmt.Errorf("ARS has no runtime directory to record a failed sync in; set storage.runtime_dir")
	}

	bootID := currentBootID()
	var stoppedBy, remove, stale []string
	consider := func(path string, marker syncFailureMarker) {
		switch {
		case bootID != "" && bootIDPattern.MatchString(marker.BootID) && marker.BootID != bootID:
			stale = append(stale, path)
			return
		case bootID != "" && marker.BootID == bootID:
			stoppedBy = appendOnce(stoppedBy, marker.Error)
		default:
			stoppedBy = appendOnce(stoppedBy, marker.Error)
			remove = append(remove, path)
		}
		if marker.FailedRegistration != "" {
			withheldRegistrations = appendOnce(withheldRegistrations, marker.FailedRegistration)
		}
	}

	runtimeDir = filepath.Clean(runtimeDir)
	if info, err := os.Stat(runtimeDir); err == nil && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("ARS cannot use its runtime directory %s (group or others can write it); give ARS's identity a directory there that only it can write and only a reboot clears", runtimeDir)
	}
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	record, err := os.OpenFile(recordPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("ARS cannot open its runtime record %s (%v); give ARS's identity a directory there that only a reboot clears", recordPath, err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = record.Close()
		}
	}()
	info, err := statRuntimeRecord(record)
	if err != nil {
		return fmt.Errorf("ARS cannot read its runtime record %s (%v); give ARS's identity a directory there that only a reboot clears", recordPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("ARS cannot use its runtime record %s (not a regular file); give ARS's identity a directory there that only a reboot clears", recordPath)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("ARS cannot use its runtime record %s (group or others can write it); remove the group and other write permission from it", recordPath)
	}
	if err := pathtrust.Service("ARS").CheckItself(pathtrust.Path{Name: "ARS's runtime record", Value: recordPath}); err != nil {
		return err
	}
	data := make([]byte, runtimeRecordSize+1)
	n, err := readRuntimeRecordAt(record, data)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("ARS cannot read its runtime record %s (%v); give ARS's identity a directory there that only a reboot clears", recordPath, err)
	}
	data = data[:n]
	clearRecord := false
	switch {
	case len(data) == 0 || (len(data) == runtimeRecordSize && len(bytes.TrimRight(data, " ")) == 0):
		clearRecord = true
	case len(data) != runtimeRecordSize:
		consider(recordPath, syncFailureMarker{Error: fmt.Sprintf("%s is not a record ARS wrote", recordPath)})
	default:
		consider(recordPath, decodeMarker(recordPath, data))
		if len(stale) > 0 {
			stale, clearRecord = nil, true
		}
	}

	for _, dir := range markerDirs {
		// A marker that is no file of ARS's own, or one that another account
		// left there while it could write dir, says nothing about what ARS
		// did, so it stops writes until the operator removes it.
		path := filepath.Join(dir, syncFailureMarkerName)
		err := pathtrust.Service("ARS").CheckItself(pathtrust.Path{Name: "the record of a failed sync", Value: path})
		var data []byte
		if err == nil {
			data, err = os.ReadFile(path)
		}
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			consider(path, syncFailureMarker{Error: fmt.Sprintf("cannot read %s: %v", path, err)})
		default:
			consider(path, decodeMarker(path, data))
		}
	}

	if len(stoppedBy) > 0 {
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
	}
	for _, path := range stale {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s, which an ARS process left before the host rebooted: %w", path, err)
		}
	}
	if clearRecord {
		if err := writeRuntimeRecord(record, recordPath, bytes.Repeat([]byte{' '}, runtimeRecordSize)); err != nil {
			return fmt.Errorf("ARS cannot write its runtime record %s (%v); give ARS's identity a directory there that only a reboot clears", recordPath, err)
		}
	}
	runtimeRecord, runtimeRecordPath, keep = record, recordPath, true
	return nil
}

// WriteFileAtomically replaces path with a new file of mode 0600 that holds
// data. It writes data to a new file in path's directory whose name starts
// with tempPrefix, syncs that file, renames it over path, and then syncs
// every directory from path's directory up to and including syncRoot, which
// must be path's directory or one of its ancestors. Once it returns nil, the
// content and every name on the way to it survive a crash. When the file
// cannot be written or synced it removes the new file and leaves path as it
// was. When a directory cannot be opened or synced, path already holds data
// but may not survive a crash; that counts as a failed sync: the caller
// reports a failure, and no later write of this process succeeds. Once a
// sync of this process has failed it refuses to write at all.
func WriteFileAtomically(path string, data []byte, tempPrefix string, syncRoot string) error {
	return writeFileAtomically(path, data, tempPrefix, syncRoot, "")
}

// WriteIndexAtomically is WriteFileAtomically for the artifact index, whose
// new content adds the registration of artifactDigest ("" for none). From
// before the new index is synced until its last directory sync succeeds, a
// failed sync records artifactDigest with the failure (pendingRegistration),
// because once the new index is renamed into place, a failure leaves on the
// disk a registration that ARS answers with a failure. Only one index write
// runs at a time: the index holds its lock across this call.
func WriteIndexAtomically(path string, data []byte, tempPrefix string, syncRoot string, artifactDigest string) error {
	return writeFileAtomically(path, data, tempPrefix, syncRoot, artifactDigest)
}

func writeFileAtomically(path string, data []byte, tempPrefix string, syncRoot string, registration string) error {
	if err := SyncFailure(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := checkSyncRoot(dir, syncRoot); err != nil {
		return err
	}
	if registration != "" {
		// A write that ends before the rename leaves no registration on the
		// disk, and one that ends after it has had its last sync clear this,
		// or a failed sync or a directory it could not open to sync record
		// it, so clearing it again is safe.
		setPendingRegistration(registration)
		defer setPendingRegistration("")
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
	if err := syncOne(tempFile, false); err != nil {
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("rename temporary file into place: %w", err)
	}
	committed = true

	return syncDirectoriesUpTo(dir, syncRoot, registration != "")
}

// syncDirectoriesUpTo syncs dir and then each parent of dir up to and
// including root, so that every directory entry on the way from root to dir
// is on stable storage. A directory is opened for reading to be synced, so
// ARS needs read permission on each of them, and one it cannot open counts
// as a failed sync. confirmsRegistration marks the sync of root as the last
// sync of an index write (syncOne).
func syncDirectoriesUpTo(dir string, root string, confirmsRegistration bool) error {
	dir = filepath.Clean(dir)
	root = filepath.Clean(root)
	for {
		if err := syncDirectory(dir, confirmsRegistration && dir == root); err != nil {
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

// syncDirectory syncs dir. A directory it cannot open, for example because
// the process is out of file descriptors or dir lost its read permission,
// cannot be synced, and what a write renamed into it may not survive a
// crash, so the failure stops writes as a failed sync does (cannotSync).
// Closing the directory cannot undo its sync and releases the descriptor
// even when it reports an error, so that error fails nothing: before, a
// registration whose sync succeeded was answered with a failure, and a
// restart served it.
func syncDirectory(dir string, confirmsRegistration bool) error {
	directory, err := os.Open(dir)
	if err != nil {
		return cannotSync(dir, err)
	}
	syncErr := syncOne(directory, confirmsRegistration)
	_ = directory.Close()
	if syncErr != nil {
		return fmt.Errorf("sync directory %s: %w", dir, syncErr)
	}
	return nil
}

// cannotSync stops writes for openErr, the failure to open dir to sync it,
// as syncOne does for a failed sync, and returns it. Once a sync of this
// process has failed it returns that failure and records nothing, so the
// records keep the first failure and the registration it found under way.
func cannotSync(dir string, openErr error) error {
	syncLock.Lock()
	defer syncLock.Unlock()
	if earlier := SyncFailure(); earlier != nil {
		return earlier
	}
	stopWrites(openErr)
	return fmt.Errorf("open directory %s to sync it: %w", dir, openErr)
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
