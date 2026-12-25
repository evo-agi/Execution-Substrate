package store

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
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
// A failure can be recorded only after it happened, and the process can be
// killed first, or while the sync hangs. The kernel may have reported the
// error to that process alone, so a later one could not learn of it. ARS
// therefore marks each sync as under way in the runtime record before it
// starts it, and clears the mark once the sync succeeded (syncOne). A process
// that finds a mark of this boot knows that a sync may have failed unseen, and
// refuses writes as after a failed one.
//
// The runtime record can be gone when the next process looks for it, for
// example because systemd removed the runtime directory with the killed one.
// The run mark in the storage root shows that: ARS puts it there before its
// first sync, and when it ends in order it removes the run mark and then
// empties the runtime record (FinishSyncs, runMark).
//
// WriteFileAtomically and the record code below are the only ARS code that
// creates, writes or renames a file; durable_guard_test.go in this package
// holds that rule.

// syncFile asks the kernel to put an open file's or directory's content and
// metadata on stable storage. It is the one call that does, so tests replace
// it to see what ARS syncs and in which order. On macOS, os.File.Sync uses
// F_FULLFSYNC, which also flushes the drive's write cache.
var syncFile = (*os.File).Sync

// syncLock is held for every sync, and firstSyncFailure holds what stopped
// this ARS process's writes: a failed sync, of this process or an earlier one,
// or an earlier process's sync that was interrupted. Because a sync starts
// only under the lock and only while no sync has failed, a write that returns
// nil ran all of its syncs before any sync of this process failed, even when
// writes run at once. It also means that at most one sync is under way, so
// the runtime record needs room for one mark only. runtimeRecord and
// markerDirs, also under syncLock, are where a failed sync is recorded: the
// runtime record, opened and locked at startup, and the storage directories
// that get a marker file. recordBootID is the host's boot ID that both name,
// read at startup: it cannot change while ARS runs, and reading it needs a
// file descriptor, which ARS may be out of when a sync fails. runMarkPath is
// the run mark that this process wrote, or "" when it wrote none.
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
	finishingSyncs        atomic.Bool
	firstSyncFailure      atomic.Pointer[stoppedWrites]
	runtimeRecord         *os.File
	runtimeRecordPath     string
	recordBootID          string
	recordRunID           string
	markerDirs            []string
	runMarkPath           string
	pendingRegistration   string
	withheldRegistrations []string
)

// stoppedWrites is why this process's writes are stopped: the refusal that
// each of them gets, an EarlierSyncFailedError or an
// EarlierSyncInterruptedError.
type stoppedWrites struct {
	refusal error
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

// EarlierSyncInterruptedError is the refusal of a write in an ARS process
// that found an earlier one's mark of a sync under way: that process ended
// before the sync did, or before it could record how the sync ended, so
// whether the sync failed is unknown. It is also the refusal of one that
// found an earlier one's run mark but not the runtime record that the mark
// names, so that whether a sync was under way is unknown too.
type EarlierSyncInterruptedError struct {
	// Path is the file or directory whose sync was under way, or "" when
	// the mark was cut short or its record is lost.
	Path string
	// LostRecord is the runtime record that the run mark names, or "" when
	// ARS has the record.
	LostRecord string
	// Remove names the files that only the operator can remove, on a host
	// where ARS cannot read a boot ID.
	Remove []string
}

func (e EarlierSyncInterruptedError) Error() string {
	when, next := " in this boot", "restart ARS"
	if len(e.Remove) > 0 {
		when, next = "", "remove "+strings.Join(e.Remove, " and ")+" and restart ARS"
	}
	if e.LostRecord != "" {
		return fmt.Sprintf("ARS stopped writing: an earlier ARS process%s did not end in order, and ARS does not have its runtime record %s, so ARS cannot tell whether a sync of its storage failed; reboot the host, then %s", when, e.LostRecord, next)
	}
	of := ""
	if e.Path != "" {
		of = " (" + e.Path + ")"
	}
	return fmt.Sprintf("ARS stopped writing: an earlier ARS process%s ended while a sync of its storage was under way%s, so ARS cannot tell whether that sync failed; reboot the host, then %s", when, of, next)
}

// SyncFailure returns the refusal that every write of this ARS process now
// gets, an EarlierSyncFailedError or an EarlierSyncInterruptedError, or nil
// while writes are not stopped. It does not wait for a sync that is running,
// so a health check can call it while the disk hangs.
func SyncFailure() error {
	if stopped := firstSyncFailure.Load(); stopped != nil {
		return stopped.refusal
	}
	return nil
}

// WithheldRegistrations returns the artifact digests that the records which
// keep this process's writes stopped name: an earlier ARS process in this
// boot was putting their registration on the disk when its sync failed or
// was interrupted, and answered it with a failure or not at all, but the
// index it renamed into place may hold it. An ARS whose writes are stopped
// cannot write that index again, so it serves the index without them. Empty
// while writes are not stopped.
func WithheldRegistrations() []string {
	syncLock.Lock()
	defer syncLock.Unlock()
	return append([]string(nil), withheldRegistrations...)
}

// syncOne syncs one open file or directory under syncLock, or refuses to once
// a sync has failed. It marks the sync as under way in the runtime record
// first and clears the mark after it succeeded, so that a process killed in
// between leaves the mark for the next one. A sync it cannot mark does not
// start, and one whose mark it cannot clear is not reported as done, since a
// later process would take it for interrupted: each counts as a failed sync.
// The first failure overwrites the mark and is logged once, with the one
// thing the operator has to do (stopWrites). confirmsRegistration marks the
// last sync of an index write: once it succeeded and its mark, which names
// the registration, is cleared, the registration is on the disk, so it clears
// pendingRegistration in the same hold of the lock, before any later failure
// could record it. Once ARS ends (FinishSyncs) it starts no sync and never
// returns, so the write that needs it is answered neither way.
func syncOne(file *os.File, confirmsRegistration bool) error {
	syncLock.Lock()
	if finishingSyncs.Load() {
		syncLock.Unlock()
		waitForExit()
	}
	defer syncLock.Unlock()
	if err := SyncFailure(); err != nil {
		return err
	}
	if err := markSync(file.Name()); err != nil {
		stopWrites(err)
		return err
	}
	if err := syncFile(file); err != nil {
		stopWrites(err)
		return err
	}
	if err := clearSyncMark(file.Name()); err != nil {
		stopWrites(err)
		return err
	}
	if confirmsRegistration {
		pendingRegistration = ""
	}
	return nil
}

// markSync writes the mark of a sync of path under way into the runtime
// record, with syncLock held. The mark is in no marker file: writing one
// would change a directory of the storage whose sync is about to start.
func markSync(path string) error {
	if runtimeRecord == nil {
		return nil
	}
	mark := syncFailureMarker{ID: recordRunID, BootID: recordBootID, SyncUnderWay: path, FailedRegistration: pendingRegistration}
	if err := writeRuntimeRecord(runtimeRecord, runtimeRecordPath, runtimeRecordPage(mark)); err != nil {
		return fmt.Errorf("cannot mark the sync of %s as under way in %s: %w", path, runtimeRecordPath, err)
	}
	return nil
}

// clearSyncMark writes the clean runtime record, holding the run ID, after
// the sync of path succeeded, with syncLock held.
func clearSyncMark(path string) error {
	if runtimeRecord == nil {
		return nil
	}
	if err := writeRuntimeRecord(runtimeRecord, runtimeRecordPath, cleanRuntimeRecord(recordRunID, recordBootID)); err != nil {
		return fmt.Errorf("cannot clear the mark of the sync of %s in %s: %w", path, runtimeRecordPath, err)
	}
	return nil
}

// FinishSyncs waits until the sync under way, if there is one, has ended, and
// lets no other sync start: it keeps syncLock. ARS calls it last before its
// process exits, so that an orderly stop never interrupts a sync and leaves
// its mark. The syncs that already wait for syncLock get it first, because a
// Go mutex serves long waiters in order; finishingSyncs keeps them from
// starting, so that ARS ends after one sync, not after all that wait, before
// whoever stops it kills it. While the disk hangs, so does FinishSyncs. The
// process then ends only when it is killed, and the mark stays, as it should.
//
// Every sync this process started has then ended, so it takes away its run
// mark and then empties the runtime record to runtimeRecordSize spaces, unless
// its writes are stopped: then both files stay as they are, because the next
// process has to stop too. It removes the run mark first: a kill between the
// two leaves no run mark and a clean record, which the next start takes as
// today; the other order would leave a run mark with a run ID beside a blank
// record, which counts as lost. A process that wrote no run mark, such as one
// that another ARS kept from starting, leaves the record and the run mark it
// found. One that wrote its own removes what is at the run mark's path now,
// and empties the runtime record. That is another ARS's only when two started
// on one storage at the same moment. When the run mark cannot be removed, ARS
// logs it and leaves the record as it is. When the record cannot be emptied
// after the run mark went, it logs that too; the clean record still holds its
// run ID, which an earlier version of ARS takes for a failed sync of this boot
// and keeps its writes stopped until the host reboots.
func FinishSyncs() {
	finishingSyncs.Store(true)
	syncLock.Lock()
	if runMarkPath == "" || SyncFailure() != nil {
		return
	}
	if err := os.Remove(runMarkPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("ARS could not remove its run mark (%v); an ARS that starts without this one's runtime record keeps its writes stopped until the host reboots", err)
		return
	}
	if err := writeRuntimeRecord(runtimeRecord, runtimeRecordPath, blankRuntimeRecord()); err != nil {
		log.Printf("ARS could not empty its runtime record (%v); an earlier version of ARS keeps its writes stopped until the host reboots", err)
	}
}

// waitForExit never returns: the process is about to end. Tests replace it to
// end only the goroutine.
var waitForExit = func() { select {} }

// setPendingRegistration sets pendingRegistration under syncLock.
func setPendingRegistration(artifactDigest string) {
	syncLock.Lock()
	defer syncLock.Unlock()
	pendingRegistration = artifactDigest
}

// runtimeRecordName is the file in the runtime directory (storage.runtime_dir)
// where ARS marks the sync under way and records a failed sync first. The
// directory is meant to be on a memory file system that only a reboot clears,
// such as /run on Linux, so the record does not depend on the storage whose
// sync failed. ARS writes its run ID and boot ID into the record when it
// starts, keeps it open, overwrites it in place with a mark or a failure
// padded to runtimeRecordSize bytes, and at an orderly end empties it to that
// many spaces: that write needs no new directory entry and no permission on
// the directory, and on a memory file system no new block.
// An ARS whose writes are stopped does not fill the record, so 0 bytes beside
// such an ARS is normal. ARS holds an exclusive lock on the record while it
// runs, because a second ARS would overwrite the first one's marks. The record
// must be a regular file that ARS opens without following a symbolic link: a
// link, to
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

// newRuntimeDirAdvice is the next action when ARS cannot use its runtime
// directory or record. An earlier ARS may have been killed in a sync, and only
// the record that this one cannot use says so: with another directory it would
// write again, unless the host rebooted (rebootFirstAdvice).
const (
	rebootFirstAdvice   = "if an ARS ran since the host started, reboot the host first; "
	newRuntimeDirAdvice = rebootFirstAdvice + "give ARS's identity a directory there that only a reboot clears"
)

// RuntimeDirRefused adds the same advice to err, the refusal of the runtime
// directory by the check of the paths ARS trusts. That check comes before
// OpenSyncFailureRecords, also when the directory is missing, and its text
// says how to repair a path, not that a record is lost with this one.
func RuntimeDirRefused(err error) error {
	return fmt.Errorf("%w; if an ARS ran since the host started, reboot the host before you make a new runtime directory or name another one", err)
}

// syncFailureMarkerName is the marker file a failed sync leaves in each
// directory ARS syncs up to, the storage root and the index directory.
const syncFailureMarkerName = ".ars-sync-failed"

// runMarkName is the run mark in the storage root (runMark).
const runMarkName = ".ars-running"

// runMark says that an ARS process of the boot BootID keeps its marks in
// RuntimeRecord. ARS writes it at startup, once its runtime record is filled,
// and removes it when it ends in order before emptying the runtime record
// (FinishSyncs), so it is there after a kill. A later process that has the
// record it names learns all it needs from the record. One that does not, because the record is missing, empty or
// another one, cannot learn whether the killed process was in a sync, and
// starts with its writes stopped unless the host rebooted since.
type runMark struct {
	ID            string `json:"id,omitempty"`
	BootID        string `json:"boot_id"`
	RuntimeRecord string `json:"runtime_record"`
}

// content returns what the file of m holds.
func (m runMark) content() []byte {
	data, _ := json.Marshal(m)
	return data
}

// readRunMark returns the run mark at path. The error is os.ErrNotExist when
// there is none or an empty one, and says what is wrong with one that ARS does
// not believe.
func readRunMark(path string) (runMark, error) {
	if err := pathtrust.Service("ARS").CheckItself(pathtrust.Path{Name: "the run mark", Value: path}); err != nil {
		return runMark{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return runMark{}, err
	}
	// ARS renames its run mark into place whole, so an empty one is what a
	// power loss left: the name reached the disk and the content did not. The
	// host booted since, so it says no more than none.
	if len(data) == 0 {
		return runMark{}, os.ErrNotExist
	}
	var mark runMark
	if err := json.Unmarshal(data, &mark); err != nil || mark.RuntimeRecord == "" || (mark.ID != "" && !runIDPattern.MatchString(mark.ID)) {
		return runMark{}, fmt.Errorf("%s is not a run mark ARS wrote", path)
	}
	return mark, nil
}

// bootIDPath holds an ID the Linux kernel draws anew at every boot. Tests
// point it elsewhere.
var bootIDPath = "/proc/sys/kernel/random/boot_id"

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// runIDPattern is the form of the run ID that ARS writes into its run mark
// and its runtime record: 16 random bytes as hexadecimal text.
var runIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// newRunID draws a run ID for a start that writes its marks.
func newRunID() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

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
// when an index write was under way the artifact digest whose registration it
// was putting on the disk, and the error. A mark of a sync under way holds the
// path being synced (SyncUnderWay) and no error. The boot and the registration
// come first, so that a failure starts as the mark that it overwrites does,
// and a record whose write a kill cut short still holds both
// (decodeRuntimeRecord).
type syncFailureMarker struct {
	ID                 string `json:"id,omitempty"`
	BootID             string `json:"boot_id"`
	FailedRegistration string `json:"failed_registration,omitempty"`
	Error              string `json:"error"`
	SyncUnderWay       string `json:"sync_under_way,omitempty"`
	// cutShort is set for a runtime record that decodeRuntimeRecord takes
	// for one whose write was cut short.
	cutShort bool
}

// clean says that m is the well-formed JSON record of an ARS process with a
// run ID and no failed or interrupted sync.
func (m syncFailureMarker) clean() bool {
	return runIDPattern.MatchString(m.ID) && !m.cutShort &&
		m.FailedRegistration == "" && m.Error == "" && m.SyncUnderWay == ""
}

// stopWrites records the first failed sync, with syncLock held: every later
// sync and write of this process is refused, and the runtime record, then a
// marker in each of markerDirs, refuses them in a later ARS process until the
// host reboots. The failure overwrites the mark of its sync in the runtime
// record, so that at every moment one of the two is there. Nothing is synced:
// the records only have to outlive this process, not a power loss, since a
// reboot clears the refusal anyway. A place that cannot be written is logged
// on a line of its own; the process keeps its writes stopped whatever was
// recorded, and leaves its run mark behind when it ends (FinishSyncs).
func stopWrites(err error) {
	marker := syncFailureMarker{ID: recordRunID, BootID: recordBootID, Error: err.Error(), FailedRegistration: pendingRegistration}
	refusal := EarlierSyncFailedError{Err: err}
	var unrecorded []string
	recorded := func(path string, writeErr error) {
		switch {
		case writeErr != nil:
			unrecorded = append(unrecorded, fmt.Sprintf("ARS could not record its stopped writes in %s (%v); reboot the host before ARS restarts", path, writeErr))
		case recordBootID == "":
			refusal.Remove = append(refusal.Remove, path)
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
	if recordBootID == "" && runMarkPath != "" {
		refusal.Remove = append(refusal.Remove, runMarkPath)
	}
	firstSyncFailure.Store(&stoppedWrites{refusal: refusal})
	log.Print(refusal.Error())
	for _, line := range unrecorded {
		log.Print(line)
	}
}

// runtimeRecordPage returns the runtime record that holds marker: its JSON
// padded with spaces to runtimeRecordSize. Where the whole would not fit, the
// error, or the path of a sync under way, is cut to its longest start, at a
// character boundary, that does; the boot ID and the failed registration are
// kept whole. A record of spaces only holds no failure; any marker, even one
// whose error was cut to nothing, holds one.
func runtimeRecordPage(marker syncFailureMarker) []byte {
	text := &marker.Error
	if marker.SyncUnderWay != "" {
		text = &marker.SyncUnderWay
	}
	whole := *text
	encode := func(length int) []byte {
		for length > 0 && length < len(whole) && !utf8.RuneStart(whole[length]) {
			length--
		}
		*text = whole[:length]
		payload, _ := json.Marshal(marker)
		return payload
	}
	payload := encode(len(whole))
	if len(payload) > runtimeRecordSize {
		// fits holds a length whose encoding fits, tooLong one whose does not.
		fits, tooLong := 0, len(whole)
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
	page := blankRuntimeRecord()
	copy(page, payload)
	return page
}

// blankRuntimeRecord returns the runtime record that holds neither a failure
// nor a mark, as an orderly end leaves it and as an earlier version left it:
// spaces only.
func blankRuntimeRecord() []byte {
	return bytes.Repeat([]byte{' '}, runtimeRecordSize)
}

// cleanRuntimeRecord returns the runtime record of an ARS process with runID:
// its run ID and the host's boot ID, padded with spaces.
func cleanRuntimeRecord(runID string, bootID string) []byte {
	payload, _ := json.Marshal(struct {
		ID     string `json:"id"`
		BootID string `json:"boot_id"`
	}{ID: runID, BootID: bootID})
	page := blankRuntimeRecord()
	copy(page, payload)
	return page
}

// writeRuntimeRecord overwrites the open runtime record with page and checks
// that path still names it, so that a later ARS process finds what it holds.
func writeRuntimeRecord(record *os.File, path string, page []byte) error {
	if _, err := overwriteRuntimeRecord(record, page); err != nil {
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

// statRuntimeRecord, lockRuntimeRecord and readRuntimeRecordAt look at the
// runtime record at startup, and overwriteRuntimeRecord writes it; tests replace
// them to see a call that fails, which an open regular file gives only on a
// failing device or on a file system without locks, and to end the process at
// one write of the record.
var (
	statRuntimeRecord   = (*os.File).Stat
	lockRuntimeRecord   = lockExclusively
	readRuntimeRecordAt = func(record *os.File, data []byte) (int, error) {
		return record.ReadAt(data, 0)
	}
	overwriteRuntimeRecord = func(record *os.File, page []byte) (int, error) {
		return record.WriteAt(page, 0)
	}
)

// lockExclusively takes an exclusive lock (flock) on file without waiting,
// and returns syscall.EWOULDBLOCK when another process holds one. The kernel
// releases the lock when file is closed, and so when the process ends however
// it ends.
func lockExclusively(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

// writeMarkerFile is writeMarker; tests replace it to see what the runtime
// record holds when the markers are written.
var writeMarkerFile = writeMarker

// writeMarker writes payload to path through a temporary file and a rename,
// so that a reader sees a whole marker or none.
func writeMarker(path string, payload []byte) error {
	tempFile, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+"-*")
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
	if err := json.Unmarshal(data, &marker); err != nil || (marker.ID != "" && !runIDPattern.MatchString(marker.ID)) {
		return syncFailureMarker{Error: fmt.Sprintf("%s is not a marker ARS wrote", path)}
	}
	return marker
}

// cutShortRecordPattern is the start of every mark and failure in the runtime
// record with a run ID: the run ID, the boot ID and, when there is one, the
// registration. earlierCutShortRecordPattern is the same start in a record of
// an earlier version, which has no run ID.
var cutShortRecordPattern = regexp.MustCompile(`^\{"id":"([0-9a-f]{32})","boot_id":"([0-9a-f-]{36})"(?:,"failed_registration":"(sha256:[0-9a-f]{64})")?`)
var earlierCutShortRecordPattern = regexp.MustCompile(`^\{"boot_id":"([0-9a-f-]{36})",(?:"failed_registration":"(sha256:[0-9a-f]{64})",)?`)

// decodeRuntimeRecord is decodeMarker for the runtime record, which ARS
// overwrites in place, so that a kill can cut a write of it short: the record
// then starts as the new one does and ends as the old one did. When the new
// one was a mark or a failure, its start names the boot it was written in,
// and a sync of that boot may have failed. That holds for a failure cut short
// over the mark of its sync too, since both start alike. Every record that one
// ARS process writes starts with the same run ID and boot ID, so one cut short
// while its mark was being cleared names its boot too. A record cut short
// before its boot ID, or one of an earlier version cut short while a mark was
// being cleared, is not one ARS can date; like any other record it does not
// know, it stops writes until the operator removes it.
func decodeRuntimeRecord(path string, data []byte) syncFailureMarker {
	if !json.Valid(data) {
		if start := cutShortRecordPattern.FindSubmatch(data); start != nil {
			return syncFailureMarker{ID: string(start[1]), BootID: string(start[2]), FailedRegistration: string(start[3]), cutShort: true}
		}
		if start := earlierCutShortRecordPattern.FindSubmatch(data); start != nil {
			return syncFailureMarker{BootID: string(start[1]), FailedRegistration: string(start[2]), cutShort: true}
		}
	}
	return decodeMarker(path, data)
}

// OpenSyncFailureRecords runs once at ARS startup, before any write, with the
// runtime directory and every directory ARS syncs up to: the storage root and
// the index directory. It opens the runtime record, creating it when it is
// missing, locks it, and keeps it open and locked for the marks and a failed
// sync of this process; ARS does not start when it cannot, or when another
// ARS process holds the lock (the error says why). It reads the record only
// under the lock, so a mark it finds is not one of a process still running. A
// failed sync that an earlier ARS process recorded, in the runtime record or
// in a marker, or a sync that it marked and never cleared, starts this
// process with its writes stopped, unless it names another boot ID than the
// host's now: then the host rebooted since, which dropped whatever the kernel
// failed to write, so ARS clears it and writes again. A record without a
// readable boot ID, or a host without one, keeps writes stopped until the
// operator removes the record after a reboot. The stop is in place before any
// error returns. The failed registrations that the stopping records name are
// withheld from reads (WithheldRegistrations); after a reboot ARS serves what
// the disk holds, since what a failed sync did not write is unknown.
//
// A run mark in the first of storageDirs, the storage root, that names this
// boot and a runtime record which is not the one opened, or which was missing,
// empty or did not carry the mark's run ID, stops writes too (runMark). A start whose writes are stopped
// leaves the runtime record and the run mark as they are, so that each later
// start in this boot finds the same. A process that may write leaves
// its own run mark there. It does so twice: first without a sync, as a marker
// is written, so that the mark is there before the first sync that a kill
// could cut off, and then as WriteFileAtomically writes, because a file that
// was never synced can be empty after a power loss, and then says nothing.
func OpenSyncFailureRecords(runtimeDir string, storageDirs ...string) error {
	if err := openSyncFailureRecords(runtimeDir, storageDirs); err != nil {
		return err
	}
	if runMarkPath == "" {
		return nil
	}
	mark := runMark{ID: recordRunID, BootID: recordBootID, RuntimeRecord: runtimeRecordPath}
	if err := WriteFileAtomically(runMarkPath, mark.content(), runMarkName+"-", filepath.Dir(runMarkPath)); err != nil {
		return fmt.Errorf("ARS cannot write its run mark %s: %w", runMarkPath, err)
	}
	return nil
}

func openSyncFailureRecords(runtimeDir string, storageDirs []string) error {
	syncLock.Lock()
	defer syncLock.Unlock()

	if runtimeRecord != nil {
		_ = runtimeRecord.Close()
		runtimeRecord, runtimeRecordPath = nil, ""
	}
	markerDirs, runMarkPath = nil, ""
	withheldRegistrations = nil
	recordBootID = currentBootID()
	recordRunID = ""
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

	bootID := recordBootID
	var failures, remove, stale []string
	var interrupted *EarlierSyncInterruptedError
	ofEarlierBoot := func(id string) bool {
		return bootID != "" && bootIDPattern.MatchString(id) && id != bootID
	}
	consider := func(path string, marker syncFailureMarker) {
		switch {
		case ofEarlierBoot(marker.BootID):
			stale = append(stale, path)
			return
		case bootID == "" || marker.BootID != bootID:
			remove = append(remove, path)
		}
		if marker.SyncUnderWay != "" || marker.cutShort {
			interrupted = &EarlierSyncInterruptedError{Path: marker.SyncUnderWay}
		} else {
			failures = appendOnce(failures, marker.Error)
		}
		if marker.FailedRegistration != "" {
			withheldRegistrations = appendOnce(withheldRegistrations, marker.FailedRegistration)
		}
	}

	runtimeDir = filepath.Clean(runtimeDir)
	if info, err := os.Stat(runtimeDir); err == nil && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("ARS cannot use its runtime directory %s (group or others can write it); %sgive ARS's identity a directory there that only it can write and only a reboot clears", runtimeDir, rebootFirstAdvice)
	}
	recordPath := filepath.Join(runtimeDir, runtimeRecordName)
	record, err := os.OpenFile(recordPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("ARS cannot open its runtime record %s (%v); %s", recordPath, err, newRuntimeDirAdvice)
	}
	keep := false
	defer func() {
		if !keep {
			_ = record.Close()
		}
	}()
	info, err := statRuntimeRecord(record)
	if err != nil {
		return fmt.Errorf("ARS cannot read its runtime record %s (%v); %s", recordPath, err, newRuntimeDirAdvice)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("ARS cannot use its runtime record %s (not a regular file); %s", recordPath, newRuntimeDirAdvice)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("ARS cannot use its runtime record %s (group or others can write it); remove the group and other write permission from it", recordPath)
	}
	if err := pathtrust.Service("ARS").CheckItself(pathtrust.Path{Name: "ARS's runtime record", Value: recordPath}); err != nil {
		return fmt.Errorf("%w; do not remove it, because it may hold a failed or interrupted sync", err)
	}
	if err := lockRuntimeRecord(record); errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("ARS cannot use its runtime record %s (another ARS process or a storage check holds it); stop that one, then start ARS", recordPath)
	} else if err != nil {
		return fmt.Errorf("ARS cannot lock its runtime record %s (%v); %s", recordPath, err, newRuntimeDirAdvice)
	}
	data := make([]byte, runtimeRecordSize+1)
	n, err := readRuntimeRecordAt(record, data)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("ARS cannot read its runtime record %s (%v); %s", recordPath, err, newRuntimeDirAdvice)
	}
	data = data[:n]
	runMarkAt := ""
	var mark runMark
	var markErr error
	if len(markerDirs) > 0 {
		runMarkAt = filepath.Join(markerDirs[0], runMarkName)
		mark, markErr = readRunMark(runMarkAt)
	}
	markTrustsID := mark.ID != "" && !ofEarlierBoot(mark.BootID)
	recordID := ""
	recordMarker := syncFailureMarker{}
	recordNeedsConsider := false
	switch {
	case len(data) == 0 || (len(data) == runtimeRecordSize && len(bytes.TrimRight(data, " ")) == 0):
	case len(data) != runtimeRecordSize:
		recordMarker = syncFailureMarker{Error: fmt.Sprintf("%s is not a record ARS wrote", recordPath)}
		recordNeedsConsider = true
	default:
		recordMarker = decodeRuntimeRecord(recordPath, data)
		recordID = recordMarker.ID
		recordNeedsConsider = !recordMarker.clean()
	}
	// A mark with a run ID trusts only the record that carries the same ID.
	// A record with another ID, or with none, counts as lost; its own failures
	// and registrations are not ARS's then. A mark of an earlier version, with
	// no run ID, goes by the rule it always did, whatever the record holds.
	recordMismatch := markTrustsID && (mark.RuntimeRecord != recordPath || recordID != mark.ID)
	if recordNeedsConsider && !recordMismatch {
		consider(recordPath, recordMarker)
		if len(stale) > 0 {
			stale = nil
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

	if runMarkAt != "" {
		switch {
		case errors.Is(markErr, os.ErrNotExist):
		case markErr != nil:
			consider(runMarkAt, syncFailureMarker{Error: markErr.Error()})
		case ofEarlierBoot(mark.BootID):
		default:
			lost := mark.RuntimeRecord != recordPath || len(data) == 0
			if mark.ID != "" {
				lost = lost || recordID != mark.ID
			}
			if lost && interrupted == nil {
				interrupted = &EarlierSyncInterruptedError{LostRecord: mark.RuntimeRecord}
			}
			// A reboot does not outdate this mark, and can lose its record. So
			// the operator removes it with whatever else stops writes.
			if bootID == "" || mark.BootID != bootID {
				remove = append(remove, runMarkAt)
			}
		}
	}

	// A failure says more than a mark beside it: the process that failed
	// could then not overwrite its mark, but left its markers.
	var refusal error
	switch {
	case len(failures) > 0:
		recordedBy := "an earlier ARS process since the host started"
		if len(remove) > 0 {
			recordedBy = "an earlier ARS process"
		}
		refusal = EarlierSyncFailedError{Err: fmt.Errorf("recorded by %s: %s", recordedBy, strings.Join(failures, "; ")), Remove: remove}
	case interrupted != nil:
		interrupted.Remove = remove
		refusal = *interrupted
	}
	if refusal != nil {
		firstSyncFailure.Store(&stoppedWrites{refusal: refusal})
		log.Print(refusal.Error())
	}
	for _, path := range stale {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s, which an ARS process left before the host rebooted: %w", path, err)
		}
	}
	// An ARS whose writes are stopped starts no sync, so it needs no filled
	// record, and it must not fill an empty one: that would pass for the lost
	// one at a later start, also where this start could not read the run mark.
	if refusal == nil {
		// Take the earlier mark away before the record gets the new run ID, so
		// a kill between the two leaves no mark that names another ID.
		if runMarkAt != "" {
			if err := os.Remove(runMarkAt); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("ARS cannot remove its earlier run mark %s: %w", runMarkAt, err)
			}
		}
		id, err := newRunID()
		if err != nil {
			return fmt.Errorf("ARS cannot draw a run ID: %w", err)
		}
		recordRunID = id
		if err := writeRuntimeRecord(record, recordPath, cleanRuntimeRecord(id, recordBootID)); err != nil {
			recordRunID = ""
			return fmt.Errorf("ARS cannot write its runtime record %s (%v); %s", recordPath, err, newRuntimeDirAdvice)
		}
		if runMarkAt != "" {
			mark := runMark{ID: id, BootID: bootID, RuntimeRecord: recordPath}
			if err := writeMarker(runMarkAt, mark.content()); err != nil {
				recordRunID = ""
				return fmt.Errorf("ARS cannot write its run mark %s: %w", runMarkAt, err)
			}
			runMarkPath = runMarkAt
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
