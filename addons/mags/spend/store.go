// Package spend holds the allowances of runs and enforces them: which run a
// token belongs to, how many requests it may make, and how much it may spend.
// Everything it decides on is in files of one folder
// (.docs/system_overview/egress_lanes.md, sections 7, 9 and 10):
//
//	<folder>/lock                    held while MAGS runs
//	<folder>/runs/<run ID>/allowance.json
//	<folder>/runs/<run ID>/ledger.jsonl
package spend

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"execution-substrate/es/contract"
	"execution-substrate/addons/mags/durable"
	"execution-substrate/addons/mags/modelaccess"
)

const (
	allowanceFile = "allowance.json"
	ledgerFile    = "ledger.jsonl"
	// folderBytes is what a run's folder counts for besides its ledger: its
	// allowance, and the blocks that small files and folders round up to.
	folderBytes = contract.MaxAllowanceBytes + 16<<10
)

// MaxConcurrentRequests is how many requests of one run MAGS handles at the
// same time.
const MaxConcurrentRequests = 8

var (
	// ErrRunToken refuses a run token. It does not say why, because the one
	// who sent it may not be the run.
	ErrRunToken = errors.New("no allowance in force for this run token")
	// ErrTooManyRequests refuses a request while the run has
	// MaxConcurrentRequests others.
	ErrTooManyRequests = errors.New("too many requests at the same time")
	// ErrSpendLimit refuses a reservation that does not fit under the cap.
	ErrSpendLimit = errors.New("the reservation does not fit under the cap")
	// ErrDiffers refuses a second allowance for a run that has another one.
	ErrDiffers = errors.New("the run has another allowance")
	// ErrFull refuses an allowance whose ledger might not fit.
	ErrFull = errors.New("the ledgers together would pass their limit")
)

// RecordError says that MAGS cannot read or write the record of a run.
type RecordError struct {
	// Permanent says that trying again does not help: the record is damaged,
	// or in a format that MAGS does not know.
	Permanent bool
	err       error
}

func (e *RecordError) Error() string { return e.err.Error() }
func (e *RecordError) Unwrap() error { return e.err }

// Store is the folder of all allowances and ledgers.
type Store struct {
	folder   string
	maxBytes int64
	now      func() time.Time
	lock     *os.File
	sync     func(*os.File) error // puts a ledger on disk

	mu   sync.Mutex
	runs map[string]*run // the runs that have made a request
}

// Open makes the folder's parts that are missing and locks it. maxBytes is
// the most that all allowances and ledgers together may come to take.
func Open(folder string, maxBytes int64, now func() time.Time) (*Store, error) {
	if err := durable.MakeFolder(folder); err != nil {
		return nil, err
	}
	lock, err := durable.LockFolder(folder)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", folder, err)
	}
	if err := durable.MakeFolder(filepath.Join(folder, "runs")); err != nil {
		lock.Close()
		return nil, err
	}
	return &Store{folder: folder, maxBytes: maxBytes, now: now, lock: lock, sync: (*os.File).Sync, runs: map[string]*run{}}, nil
}

// Close writes what an earlier failure of the disk kept out of the ledgers and
// lets another process use the folder.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.runs {
		r.mu.Lock()
		r.settle()
		r.mu.Unlock()
	}
	return s.lock.Close()
}

func (s *Store) runFolder(runID string) string { return filepath.Join(s.folder, "runs", runID) }

// Lookup returns the stored bytes of a run's allowance, or nil.
func (s *Store) Lookup(runID string) ([]byte, error) {
	if !contract.ValidRunID(runID) {
		return nil, nil
	}
	encoded, err := readFile(filepath.Join(s.runFolder(runID), allowanceFile), contract.MaxAllowanceBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return encoded, err
}

// Put stores an allowance and starts the run's ledger. A run has one
// allowance for good: Put reports false when the same one is already there,
// and ErrDiffers when another one is. A new one is stored only when check
// returns no error.
func (s *Store) Put(allowance contract.Allowance, check func() error) (created bool, err error) {
	encoded, err := allowance.Encode()
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.Lookup(allowance.Run.ID)
	if err != nil {
		return false, err
	}
	if stored != nil {
		if !bytes.Equal(stored, encoded) {
			return false, ErrDiffers
		}
		return false, nil
	}
	if err := check(); err != nil {
		return false, err
	}
	s.forgetEnded()
	used, err := s.usedBytes()
	if err != nil {
		return false, err
	}
	if used+folderBytes+MaxLedgerBytes > s.maxBytes {
		return false, ErrFull
	}
	first, err := encodeLine(header{Schema: LedgerSchema, Run: headerRun{ID: allowance.Run.ID}, Lane: allowance.Lane})
	if err != nil {
		return false, err
	}
	folder := s.runFolder(allowance.Run.ID)
	if err := durable.MakeFolder(folder); err != nil {
		return false, err
	}
	// The ledger comes first: an allowance in force always has one, so a
	// missing ledger is damage and never a fresh budget.
	if err := durable.ReplaceFile(filepath.Join(folder, ledgerFile), first); err != nil {
		return false, err
	}
	if err := durable.ReplaceFile(filepath.Join(folder, allowanceFile), encoded); err != nil {
		return false, err
	}
	return true, nil
}

// usedBytes is what the stored runs may come to take.
func (s *Store) usedBytes() (int64, error) {
	folders, err := os.ReadDir(filepath.Join(s.folder, "runs"))
	if err != nil {
		return 0, err
	}
	var used int64
	for _, folder := range folders {
		if contract.ValidRunID(folder.Name()) {
			used += folderBytes + s.ledgerRoom(folder.Name())
		}
	}
	return used, nil
}

// ledgerRoom is what the ledger of a run may come to take: its size once the
// allowance has ended, and the longest there can be when it has not or when
// MAGS cannot tell.
func (s *Store) ledgerRoom(runID string) int64 {
	encoded, err := s.Lookup(runID)
	if err != nil {
		return MaxLedgerBytes
	}
	// A crash can leave a ledger without its allowance.
	if encoded != nil {
		if _, endsAt, err := contract.DecodeAllowance(encoded); err != nil || s.now().Before(endsAt) {
			return MaxLedgerBytes
		}
	}
	info, err := os.Lstat(filepath.Join(s.runFolder(runID), ledgerFile))
	if errors.Is(err, fs.ErrNotExist) {
		return 0
	}
	if err != nil {
		return MaxLedgerBytes
	}
	return info.Size()
}

// forgetEnded drops ended runs from memory once their ledgers are whole. Their
// files stay.
func (s *Store) forgetEnded() {
	now := s.now()
	for id, r := range s.runs {
		r.mu.Lock()
		if !now.Before(r.endsAt) && r.active == 0 && r.settle() {
			r.forgotten = true
			r.closeLedger()
			delete(s.runs, id)
		}
		r.mu.Unlock()
	}
}

// Begin takes the token of a request and counts the request for its run. It
// returns ErrRunToken when no allowance is in force for the token on this
// lane, and a *RecordError when the run's record cannot be read. With
// ErrTooManyRequests it also returns the request, which its caller then
// refuses. Every request it returns must be closed.
func (s *Store) Begin(token, lane string) (*Request, error) {
	runID, ok := contract.RunIDOfToken(token)
	if !ok {
		return nil, ErrRunToken
	}
	r, err := s.find(runID)
	if err != nil {
		return nil, err
	}
	if r == nil ||
		subtle.ConstantTimeCompare([]byte(contract.RunTokenDigest(token)), []byte(r.allowance.Run.TokenDigest)) != 1 ||
		r.allowance.Lane != lane {
		return nil, ErrRunToken
	}
	return r.begin()
}

// find returns the run with an allowance whose end has not come, or nil. An
// ended run stays out of memory, so its token is refused without a look at its
// ledger, however often it comes back.
func (s *Store) find(runID string) (*run, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[runID]
	if r == nil {
		encoded, err := s.Lookup(runID)
		if err != nil && !errors.Is(err, errForeignFile) {
			return nil, &RecordError{err: fmt.Errorf("read the allowance of %s: %w", runID, err)}
		}
		if err == nil && encoded == nil {
			return nil, nil
		}
		r = &run{store: s, folder: s.runFolder(runID)}
		if err == nil {
			r.allowance, r.endsAt, err = contract.DecodeAllowance(encoded)
		}
		if err == nil && r.allowance.Run.ID != runID {
			err = errors.New("it is for another run")
		}
		if err == nil {
			r.access, err = modelaccess.Parse(r.allowance.DoorSettings)
		}
		if err != nil {
			r.unreadable = &RecordError{Permanent: true, err: fmt.Errorf("the allowance of %s is damaged: %w", runID, err)}
			log.Printf("mags: %v", r.unreadable)
		}
	}
	if r.unreadable == nil && !s.now().Before(r.endsAt) {
		return nil, nil
	}
	s.runs[runID] = r
	if r.unreadable != nil {
		return nil, r.unreadable
	}
	return r, nil
}

// errForeignFile says that a file is not one that MAGS wrote.
var errForeignFile = errors.New("it is not a file that MAGS writes")

// readFile reads a regular file of at most limit bytes. It follows no link.
func readFile(path string, limit int64) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%w: it is a link", errForeignFile)
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: it is not a regular file", errForeignFile)
	}
	return readAll(file, limit)
}

// readAll never returns a part of what is there.
func readAll(file io.Reader, limit int64) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("%w: it is longer than %d bytes", errForeignFile, limit)
	}
	return content, nil
}
