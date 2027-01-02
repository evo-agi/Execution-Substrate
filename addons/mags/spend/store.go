// Package spend holds the budgets of runs and enforces them: how many requests a
// run may make, and how much it may spend. Everything it decides on is in files
// of one folder
// (.docs/system_overview/model_access_governance.md, sections 6 and 7):
//
//	<folder>/lock             held while MAGS runs
//	<folder>/<run ID>.jsonl   the ledger of a run
package spend

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"execution-substrate/addons/mags/durable"
	"execution-substrate/addons/mags/money"
	"execution-substrate/addons/mags/runlookup"
)

const (
	// ledgerSuffix ends the name of a ledger's file.
	ledgerSuffix = ".jsonl"
	// blockBytes is what the size of a file can round up to on a disk.
	blockBytes = 4 << 10
)

// lookInterval is the shortest time between two looks of HasRoom while no new
// run comes.
const lookInterval = 10 * time.Second

// MaxConcurrentRequests is how many requests of one run MAGS handles at the
// same time.
const MaxConcurrentRequests = 8

var (
	// ErrExpired refuses a request of a run whose end has come.
	ErrExpired = errors.New("the run has ended")
	// ErrTooManyRequests refuses a request while the run has
	// MaxConcurrentRequests others.
	ErrTooManyRequests = errors.New("too many requests at the same time")
	// ErrBudgetEnded refuses every further request of a run.
	ErrBudgetEnded = errors.New("the budget of the run has ended")
	// ErrOtherAddress refuses a request from another address than that of the
	// first request of its run.
	ErrOtherAddress = errors.New("the run is known at another address")
	// ErrSpendLimit refuses a reservation that does not fit under the cap.
	ErrSpendLimit = errors.New("the reservation does not fit under the cap")
)

var (
	// errFull says that the owner's limit has no room for a new ledger, and
	// errDiskFull that the disk has none.
	errFull     = errors.New("the ledgers could pass state.max_bytes: remove those of ended runs from state.dir, or raise the limit")
	errDiskFull = errors.New("the disk of state.dir has no room for the longest ledger of one more run: free some")
)

// RecordError says that MAGS cannot read, begin or write the record of a run.
type RecordError struct {
	// Permanent says that trying again does not help: the record is damaged,
	// in a format that MAGS does not know, or of another scope, or MAGS has
	// tried too often.
	Permanent bool
	err       error
}

func (e *RecordError) Error() string { return e.err.Error() }
func (e *RecordError) Unwrap() error { return e.err }

// Run is a run that may use MAGS, as the platform names it.
type Run struct {
	ID        string
	Scope     string
	ExpiresAt time.Time
	// Address is where this request of the run came from.
	Address netip.Addr
}

// Store is the folder of all ledgers.
type Store struct {
	folder   string
	maxBytes int64
	now      func() time.Time
	lock     *os.File
	sync     func(*os.File) error // puts a ledger on disk
	hasSpace func(folder string, bytes int64, files uint64) (bool, error)

	mu   sync.Mutex
	runs map[string]*run // the runs that have made a request

	// room is held from the look at what all ledgers take to the begin of a
	// new one. It is locked after the mu of a run, and never before.
	room    sync.Mutex
	looked  time.Time // when HasRoom last looked, zero once a new run came
	hasRoom bool      // what it saw
}

// Open locks the folder. maxBytes is the most that all ledgers together may
// come to take. Open never makes the folder: without it, the ledgers of runs in
// progress may be gone, and each of them would get its cap once more.
func Open(folder string, maxBytes int64, now func() time.Time) (*Store, error) {
	if info, err := os.Stat(folder); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s is missing: make it before the first start, or bring it back with its ledgers", folder)
	} else if err != nil {
		return nil, err
	} else if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", folder)
	}
	lock, err := durable.LockFolder(folder)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", folder, err)
	}
	return &Store{folder: folder, maxBytes: maxBytes, now: now, lock: lock, sync: (*os.File).Sync, hasSpace: durable.HasSpace, runs: map[string]*run{}}, nil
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

func (s *Store) ledgerPath(runID string) string {
	return filepath.Join(s.folder, runID+ledgerSuffix)
}

// Begin counts a request for its run, whose budget is most. The first request
// of a run begins its ledger, which keeps the address of the run. Begin refuses
// a request from another one with ErrOtherAddress before it counts it. With
// ErrTooManyRequests and ErrBudgetEnded it can also return the request, which
// its caller then refuses. Any other error comes without one. Every request it
// returns must be closed.
func (s *Store) Begin(of Run, most money.Amount) (*Request, error) {
	if !runlookup.ValidName(of.ID) {
		return nil, fmt.Errorf("%q cannot be the name of a ledger", of.ID)
	}
	r, err := s.find(of)
	if err != nil {
		return nil, err
	}
	return r.begin(of.Address, most)
}

// find returns the run, in memory from here on.
func (s *Store) find(of Run) (*run, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.now().Before(of.ExpiresAt) {
		return nil, ErrExpired
	}
	r := s.runs[of.ID]
	if r == nil {
		s.forgetEnded()
		r = &run{store: s, Run: of}
		s.runs[of.ID] = r
	}
	if r.Scope != of.Scope {
		return nil, &RecordError{Permanent: true, err: fmt.Errorf("the ledger of %s is of scope %s, and not of %s", of.ID, r.Scope, of.Scope)}
	}
	return r, nil
}

// forgetEnded drops ended runs from memory once their ledgers are whole. Their
// files stay.
func (s *Store) forgetEnded() {
	now := s.now()
	for id, r := range s.runs {
		// A run that is busy with its ledger must not hold up the others.
		if !r.mu.TryLock() {
			continue
		}
		if !now.Before(r.ExpiresAt) && r.active == 0 && r.settle() {
			r.forgotten = true
			r.closeLedger()
			delete(s.runs, id)
		}
		r.mu.Unlock()
	}
}

// beginLedger puts the first line of a new ledger on disk, if the longest
// ledger there can be still fits.
func (s *Store) beginLedger(of Run) error {
	first, err := encodeLine(header{Schema: ledgerSchema, Run: headerRun{ID: of.ID, Address: of.Address}, Scope: of.Scope, ExpiresAt: formatTime(of.ExpiresAt)})
	if err != nil {
		return err
	}
	s.room.Lock()
	defer s.room.Unlock()
	s.looked = time.Time{}
	if err := s.checkRoom(); err != nil {
		return err
	}
	return durable.ReplaceFile(s.ledgerPath(of.ID), first)
}

// checkRoom says why there is no room for the longest ledger there can be, under
// the owner's limit or on the disk.
func (s *Store) checkRoom() error {
	const oneMore = MaxLedgerBytes + blockBytes
	const filesOfIt = 2 // run.read writes the new ledger again, beside itself
	used, err := s.usedBytes()
	if err != nil {
		return err
	}
	if used+oneMore > s.maxBytes {
		return errFull
	}
	fits, err := s.hasSpace(s.folder, oneMore, filesOfIt)
	if err != nil {
		return err
	}
	if !fits {
		return errDiskFull
	}
	return nil
}

// HasRoom reports whether the ledger of one more run would fit. It looks at the
// folder anew when a new run has come since, and otherwise at most once in 10
// seconds: a health request must not become work for the disk.
func (s *Store) HasRoom() bool {
	s.room.Lock()
	defer s.room.Unlock()
	if now := s.now(); s.looked.IsZero() || now.Sub(s.looked) >= lookInterval {
		err := s.checkRoom()
		if err != nil {
			log.Printf("mags: no new run can use MAGS: %v", err)
		}
		s.looked, s.hasRoom = now, err == nil
	}
	return s.hasRoom
}

// usedBytes is what the files of the folder may come to take.
func (s *Store) usedBytes() (int64, error) {
	files, err := os.ReadDir(s.folder)
	if err != nil {
		return 0, err
	}
	var used int64
	for _, file := range files {
		info, err := file.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // The owner has just removed it.
		}
		if err != nil {
			return 0, err
		}
		size := info.Size()
		if strings.HasSuffix(file.Name(), ledgerSuffix) && !s.hasEnded(file.Name()) {
			size = max(size, MaxLedgerBytes)
		}
		used += size + blockBytes
	}
	return used, nil
}

// hasEnded reports whether a ledger says that the end of its run has come, so
// that it grows no more. It is false when MAGS cannot tell.
func (s *Store) hasEnded(name string) bool {
	file, err := openFile(filepath.Join(s.folder, name))
	if err != nil {
		return false
	}
	defer file.Close()
	line, err := bufio.NewReaderSize(file, MaxLineBytes).ReadSlice('\n')
	if err != nil {
		return false
	}
	_, expiresAt, err := readHeader(line)
	return err == nil && !s.now().Before(expiresAt)
}

// errForeignFile says that a file is not one that MAGS wrote.
var errForeignFile = errors.New("it is not a file that MAGS writes")

// openFile opens a regular file for reading. It follows no link.
func openFile(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%w: it is a link", errForeignFile)
	}
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%w: it is not a regular file", errForeignFile)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// readFile reads a regular file of at most limit bytes.
func readFile(path string, limit int64) ([]byte, error) {
	file, err := openFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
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
