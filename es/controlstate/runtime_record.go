package controlstate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"
)

// RuntimeRecord carries one fact over a restart of ES in the same boot of
// the host: that a write to the installation database ended with an
// unknown outcome (ErrCommitUnknown) and that no write has committed since.
// After a disk error at a sync the kernel can go on answering reads with
// what it holds in memory, which the disk may not hold, until the host
// reboots; so a floor read then, by the process that wrote it or by a later
// one in the same boot, may not be on the disk.
//
// The record is one file for each installation (RuntimeRecordName), in the
// runtime folder that state.runtime_dir names: a folder meant to be on a
// file system that only a reboot clears, apart from the state folder's
// disk, such as one under /run on Linux. OpenRuntimeRecord fills a new
// record with runtimeRecordSize spaces and keeps it open; Mark overwrites
// it in place with a mark padded to the same size, so that recording a
// write of unknown outcome needs no new name in the folder and, on a memory
// file system, no new block; Clear writes the spaces again. A mark names
// the host's boot ID (/proc/sys/kernel/random/boot_id): a record whose mark
// names another boot is cleared when it is opened, since that reboot
// dropped whatever the kernel held, and a read now returns what the disk
// holds. Where no boot ID can be read, as on macOS, a mark stays until a
// write commits. Nothing is synced: the record has to outlive the process,
// not a power loss, after which the host has rebooted anyway.
//
// The record is not safe for concurrent use: its one caller serializes it.
type RuntimeRecord struct {
	file     *os.File
	path     string
	marked   bool
	recorded string
}

const (
	runtimeRecordPrefix = "es-write-outcome-"
	runtimeRecordSize   = 4096
)

// bootIDPath holds an ID the Linux kernel draws anew at every boot. Tests
// point it elsewhere.
var bootIDPath = "/proc/sys/kernel/random/boot_id"

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// currentBootID returns the host's boot ID, or "" when there is none in the
// kernel's form to read: then a reboot cannot be told.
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

// runtimeMark is what a marked record holds: the boot, the floor and value
// of the write whose outcome is unknown, and its error.
type runtimeMark struct {
	BootID string `json:"boot_id"`
	Floor  string `json:"floor"`
	Value  int64  `json:"value"`
	Error  string `json:"error"`
}

// RuntimeRecordName is the file name of installation's runtime record.
func RuntimeRecordName(installation Installation) string {
	return runtimeRecordPrefix + hex.EncodeToString(installation.ID[:])
}

// OpenRuntimeRecord opens installation's runtime record in dir, which must
// be a folder that checkFolder accepts, creating the record when it is
// missing. It refuses a record that is a link, is not a regular file, has
// more than one name, or is not ES's own with no access for its group and
// others, because another account that could write it could clear a mark.
// A record that holds anything but spaces or a mark of another boot stays
// marked: Unconfirmed reports it.
func OpenRuntimeRecord(dir string, installation Installation) (*RuntimeRecord, error) {
	if err := checkFolder(dir, "the runtime folder"); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, RuntimeRecordName(installation))
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: the runtime record %s is a link", ErrUnsafe, path)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	record := &RuntimeRecord{file: file, path: path}
	if err := record.load(); err != nil {
		_ = file.Close()
		return nil, err
	}
	return record, nil
}

func (r *RuntimeRecord) load() error {
	info, err := r.file.Stat()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: the runtime record %s is not a regular file", ErrUnsafe, r.path)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
		return fmt.Errorf("%w: the runtime record %s has more than one name", ErrUnsafe, r.path)
	}
	if err := checkOwnerAndMode(r.path, info); err != nil {
		return err
	}
	data := make([]byte, runtimeRecordSize+1)
	n, err := r.file.ReadAt(data, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	data = data[:n]
	if n == runtimeRecordSize && len(bytes.TrimRight(data, " ")) == 0 {
		return nil
	}
	if n > 0 {
		var mark runtimeMark
		decoded := n == runtimeRecordSize && json.Unmarshal(bytes.TrimRight(data, " "), &mark) == nil
		boot := currentBootID()
		if !decoded || boot == "" || !bootIDPattern.MatchString(mark.BootID) || mark.BootID == boot {
			r.marked = true
			r.recorded = "it holds no mark ES wrote"
			if decoded {
				r.recorded = fmt.Sprintf("the write of %s %d ended with an unknown outcome: %s", mark.Floor, mark.Value, mark.Error)
			}
			return nil
		}
	}
	// A new record, or a mark of another boot.
	r.marked = true
	return r.Clear()
}

// Unconfirmed reports whether the record holds a write of unknown outcome
// that no write has committed after.
func (r *RuntimeRecord) Unconfirmed() bool { return r.marked }

// Recorded says what a marked record holds, for ES's log.
func (r *RuntimeRecord) Recorded() string { return r.recorded }

// Path is the record's path.
func (r *RuntimeRecord) Path() string { return r.path }

// Mark records that the write of value as the floor of that name ended with
// cause, an unknown outcome. The record counts as marked even when the
// write fails, so that Clear tries again.
func (r *RuntimeRecord) Mark(name FloorName, value int64, cause error) error {
	mark := runtimeMark{BootID: currentBootID(), Floor: string(name), Value: value, Error: cause.Error()}
	r.marked = true
	r.recorded = fmt.Sprintf("the write of %s %d ended with an unknown outcome: %s", mark.Floor, mark.Value, mark.Error)
	return r.overwrite(runtimeMarkPage(mark))
}

// Clear empties a marked record, after a write that committed.
func (r *RuntimeRecord) Clear() error {
	if !r.marked {
		return nil
	}
	if err := r.overwrite(bytes.Repeat([]byte{' '}, runtimeRecordSize)); err != nil {
		return err
	}
	r.marked, r.recorded = false, ""
	return nil
}

// Close closes the record; it keeps what it holds.
func (r *RuntimeRecord) Close() error {
	if r == nil || r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	return err
}

// overwrite puts page in the record, cuts it to page's size, and checks that
// the record's path still names the open file, so that a later ES finds
// what it holds.
func (r *RuntimeRecord) overwrite(page []byte) error {
	if r.file == nil {
		return ErrClosed
	}
	if _, err := r.file.WriteAt(page, 0); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	opened, err := r.file.Stat()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if opened.Size() != int64(len(page)) {
		if err := r.file.Truncate(int64(len(page))); err != nil {
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
	}
	named, err := os.Lstat(r.path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !os.SameFile(opened, named) {
		return fmt.Errorf("%w: %s names another file now", ErrUnavailable, r.path)
	}
	return nil
}

// runtimeMarkPage is mark's JSON padded with spaces to runtimeRecordSize.
// Where the whole would not fit, the error is cut, at a character
// boundary, to its longest start that does.
func runtimeMarkPage(mark runtimeMark) []byte {
	encode := func(length int) []byte {
		for length > 0 && length < len(mark.Error) && !utf8.RuneStart(mark.Error[length]) {
			length--
		}
		cut := mark
		cut.Error = mark.Error[:length]
		payload, _ := json.Marshal(cut)
		return payload
	}
	payload := encode(len(mark.Error))
	if len(payload) > runtimeRecordSize {
		fits, tooLong := 0, len(mark.Error)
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
