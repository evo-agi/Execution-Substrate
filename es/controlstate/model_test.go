package controlstate

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// modelMaxTrustFloor is the highest floor that Init and Restore accept.
// .docs/system_overview/configuration.md, ES, "state": "-trust-floor takes
// a whole number from 0 to 9007199254740990, one below the highest
// sequence EGS can sign, so that EGS can always publish above the floor."
const modelMaxTrustFloor int64 = 9007199254740990

// modelOrderSeeds is the fixed list of seeds the ordinary test runs. Each
// seed makes one independent random order of operations.
var modelOrderSeeds = []int64{
	1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
	11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
	21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
	31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
	41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
	51, 52, 53, 54, 55, 56, 57, 58, 59, 60,
	61, 62, 63, 64, 65, 66, 67, 68, 69, 70,
	71, 72, 73, 74, 75, 76, 77, 78, 79, 80,
	81, 82, 83, 84, 85, 86, 87, 88, 89, 90,
	91, 92, 93, 94, 95, 96, 97, 98, 99, 100,
	101, 102, 103, 104, 105, 106, 107, 108, 109, 110,
	111, 112, 113, 114, 115, 116, 117, 118, 119, 120,
	121, 122, 123, 124, 125, 126, 127, 128, 129, 130,
	131, 132, 133, 134, 135, 136, 137, 138, 139, 140,
	141, 142, 143, 144, 145, 146, 147, 148, 149, 150,
	151, 152, 153, 154, 155, 156, 157, 158, 159, 160,
	161, 162, 163, 164, 165, 166, 167, 168, 169, 170,
	171, 172, 173, 174, 175, 176, 177, 178, 179, 180,
	181, 182, 183, 184, 185, 186, 187, 188, 189, 190,
	191, 200, 300, 400, 500, 600, 700, 800, 900, 1000,
}

// modelErrorKind is the refusal the model expects; errModelFloorOutOfRange
// stands for the one refusal checkTrustFloor makes, which has none of the
// package's own error kinds.
var errModelFloorOutOfRange = errors.New("the trust floor is out of range")

var modelErrors = []struct {
	name string
	err  error
}{
	{"ErrNotFound", ErrNotFound},
	{"ErrExists", ErrExists},
	{"ErrLeftover", ErrLeftover},
	{"ErrHeld", ErrHeld},
	{"ErrNoFloor", ErrNoFloor},
	{"ErrStale", ErrStale},
	{"ErrNotHigher", ErrNotHigher},
	{"ErrCommitUnknown", ErrCommitUnknown},
	{"ErrUnsafe", ErrUnsafe},
	{"ErrUnsupported", ErrUnsupported},
	{"ErrCorrupt", ErrCorrupt},
	{"ErrUnavailable", ErrUnavailable},
	{"ErrClosed", ErrClosed},
}

func modelErrorKind(err error) string {
	if err == nil {
		return "nil"
	}
	if err == errModelFloorOutOfRange {
		return "floor out of range"
	}
	for _, known := range modelErrors {
		if errors.Is(err, known.err) {
			return known.name
		}
	}
	return "other"
}

func modelMatchError(got, want error) error {
	wantKind := modelErrorKind(want)
	gotKind := modelErrorKind(got)
	if wantKind == "floor out of range" {
		if got == nil || gotKind != "other" || !strings.Contains(got.Error(), "the trust floor must be from 0 to") {
			return fmt.Errorf("error: got %s (%v), want a floor out-of-range refusal with none of the package's kinds", gotKind, got)
		}
		return nil
	}
	if gotKind != wantKind {
		return fmt.Errorf("error: got %s (%v), want %s", gotKind, got, wantKind)
	}
	return nil
}

// stateModel is what package controlstate promises about the state folder
// after any order of operations: whether a database exists, its epoch, its
// floors, and whether a Store holds it open.
//
// Three rules here are not promises from a quoted sentence, and are only
// what the package does today: when two refusals apply, a closed store
// comes before an ended context (ErrClosed before ErrUnavailable), and a
// stale revision comes before a value that is not higher (ErrStale before
// ErrNotHigher); a stale RaiseFloor returns the stored floor, while a
// stale ConfirmFloor returns the zero Floor; and a second Close returns nil.
type stateModel struct {
	present bool
	epoch   int64
	floors  map[FloorName]Floor
	isOpen  bool
}

// init says what Init promises.
//
// controlstate.go, Init: "Init makes a new installation database in dir:
// a new installation ID from the operating system's random source, epoch
// 1, and the trust sequence floor at trustFloor with no digest. It refuses
// when dir already holds the database or one of its files."
// controlstate.go, Installation: "Installation is the identity of one
// installation: an ID drawn from the operating system's random source when
// the database is made, and the epoch, which only a restore raises."
// sqlite.go, checkTrustFloor: "checkTrustFloor accepts a trust sequence
// floor that Init or Restore may set: from 0 to maxTrustFloor. Its refusal
// has none of this package's kinds: the caller gave a value out of range,
// and no database is damaged."
// controlstate.go, ErrExists: "Init found an installation database in the
// folder."
// controlstate.go, ErrUnavailable: "the database could not be read or
// written."
func (m *stateModel) init(trustFloor int64, ended bool) (Installation, Floor, error) {
	if trustFloor < 0 || trustFloor > modelMaxTrustFloor {
		return Installation{}, Floor{}, errModelFloorOutOfRange
	}
	if m.present {
		return Installation{}, Floor{}, ErrExists
	}
	if ended {
		return Installation{}, Floor{}, ErrUnavailable
	}
	if m.floors == nil {
		m.floors = map[FloorName]Floor{}
	}
	m.present = true
	m.epoch = 1
	floor := Floor{Value: trustFloor, Revision: 1, Epoch: 1}
	m.floors[FloorTrustSequence] = floor
	return Installation{Epoch: 1}, floor, nil
}

// open says what Open promises.
//
// controlstate.go, Open: "Open opens the installation database in dir,
// which must exist. It refuses a folder or file that is not safe ... a
// database of another kind or format ... and one that another process
// holds."
// controlstate.go, ErrNotFound: "the folder holds no installation
// database."
// controlstate.go, ErrHeld: "another process has the installation
// database open."
// .docs/system_overview/configuration.md, ES, "state": "One ES at a time:
// ES holds the database's lock while it runs, and a second ES, es state
// init or es state restore on the same folder is refused."
// sqlite.go, uncancelable: "uncancelable refuses a context that has
// already ended and returns one that its end does not reach, for a
// transaction." An ended context is refused as ErrUnavailable before a
// lock is taken, but a missing database is ErrNotFound without one.
func (m *stateModel) open(ended bool) error {
	if !m.present {
		return ErrNotFound
	}
	if ended {
		return ErrUnavailable
	}
	if m.isOpen {
		return ErrHeld
	}
	m.isOpen = true
	return nil
}

// restore says what Restore promises.
//
// controlstate.go, Restore: "Restore applies the restore rule to the
// installation database in dir after a restore of the host or of the
// database: it starts a new epoch, and sets the trust sequence floor to
// the higher of its stored value and trustFloor, the value proven outside
// the restored state, with no digest, so that only a higher value is
// accepted afterwards. ... It returns the installation and the trust
// sequence floor as stored before and after."
// .docs/system_overview/configuration.md, ES, "state": "It raises the
// installation's epoch by one and sets the trust floor to the higher of
// the restored floor and <n>, with no lists, so ES then accepts EGS trust
// only under a higher sequence".
// controlstate.go, Floor: "Value only rises. Digest names what the value
// was raised with; after a restore it names nothing (DigestKnown is false)
// until a higher value is stored. Revision rises by one with each write
// and is what RaiseFloor compares. Epoch is the epoch of the write that set
// the floor."
func (m *stateModel) restore(trustFloor int64, ended bool) (before, after Floor, installation Installation, err error) {
	if trustFloor < 0 || trustFloor > modelMaxTrustFloor {
		return Floor{}, Floor{}, Installation{}, errModelFloorOutOfRange
	}
	if !m.present {
		return Floor{}, Floor{}, Installation{}, ErrNotFound
	}
	if ended {
		return Floor{}, Floor{}, Installation{}, ErrUnavailable
	}
	if m.isOpen {
		return Floor{}, Floor{}, Installation{}, ErrHeld
	}
	before = m.floors[FloorTrustSequence]
	m.epoch++
	after = Floor{
		Value:    before.Value,
		Revision: before.Revision + 1,
		Epoch:    m.epoch,
	}
	if trustFloor > after.Value {
		after.Value = trustFloor
	}
	m.floors[FloorTrustSequence] = after
	return before, after, Installation{Epoch: m.epoch}, nil
}

// installation says what Store.Installation promises.
//
// controlstate.go, Store.Installation: "Installation returns the stored
// installation."
// controlstate.go, ErrClosed: "the Store was closed."
func (m *stateModel) installation(ended bool) (Installation, error) {
	if !m.isOpen {
		return Installation{}, ErrClosed
	}
	if ended {
		return Installation{}, ErrUnavailable
	}
	return Installation{Epoch: m.epoch}, nil
}

// floor says what Store.Floor promises.
//
// controlstate.go, Store.Floor: "Floor returns the stored floor of that
// name, or ErrNoFloor when the database has no floor of that name."
func (m *stateModel) floor(name FloorName, ended bool) (Floor, error) {
	if !m.isOpen {
		return Floor{}, ErrClosed
	}
	if ended {
		return Floor{}, ErrUnavailable
	}
	floor, ok := m.floors[name]
	if !ok {
		return Floor{}, ErrNoFloor
	}
	return floor, nil
}

// raiseFloor says what Store.RaiseFloor promises.
//
// controlstate.go, Store.RaiseFloor: "RaiseFloor stores value and digest as
// the floor of that name, only if the floor's revision is still
// expectedRevision and value is higher than the stored value. It returns
// the floor as stored. ErrNoFloor says the name has no floor, ErrStale that
// the revision moved, ErrNotHigher that the value is not higher, and
// ErrCommitUnknown that the write may or may not have been stored".
// controlstate.go, Floor: "Digest names what the value was raised with; ...
// Revision rises by one with each write ... Epoch is the epoch of the write
// that set the floor."
func (m *stateModel) raiseFloor(name FloorName, expectedRevision, value int64, digest [32]byte, ended bool) (Floor, error) {
	if !m.isOpen {
		return Floor{}, ErrClosed
	}
	if ended {
		return Floor{}, ErrUnavailable
	}
	stored, ok := m.floors[name]
	if !ok {
		return Floor{}, ErrNoFloor
	}
	if stored.Revision != expectedRevision {
		return stored, ErrStale
	}
	if value <= stored.Value {
		return stored, ErrNotHigher
	}
	raised := Floor{
		Value:       value,
		Digest:      digest,
		DigestKnown: true,
		Revision:    stored.Revision + 1,
		Epoch:       m.epoch,
	}
	m.floors[name] = raised
	return raised, nil
}

// confirmFloor says what Store.ConfirmFloor promises.
//
// controlstate.go, Store.ConfirmFloor: "ConfirmFloor writes the stored
// floor of that name again, with its value and digest unchanged and its
// revision one higher, only if the revision is still expectedRevision, and
// returns the floor as stored. ... ErrNoFloor says the name has no floor,
// ErrStale that the revision moved".
func (m *stateModel) confirmFloor(name FloorName, expectedRevision int64, ended bool) (Floor, error) {
	if !m.isOpen {
		return Floor{}, ErrClosed
	}
	if ended {
		return Floor{}, ErrUnavailable
	}
	stored, ok := m.floors[name]
	if !ok {
		return Floor{}, ErrNoFloor
	}
	if stored.Revision != expectedRevision {
		return Floor{}, ErrStale
	}
	confirmed := stored
	confirmed.Revision++
	confirmed.Epoch = m.epoch
	m.floors[name] = confirmed
	return confirmed, nil
}

// close says what Store.Close promises.
//
// controlstate.go, Store.Close: "Close releases the database and its lock."
func (m *stateModel) close() error {
	m.isOpen = false
	return nil
}

func TestStateModelReportsAMissingFloor(t *testing.T) {
	m := &stateModel{present: true, epoch: 1, floors: map[FloorName]Floor{}, isOpen: true}
	const missing FloorName = "missing"
	for _, test := range []struct {
		name string
		call func() (Floor, error)
	}{
		{"Floor", func() (Floor, error) { return m.floor(missing, false) }},
		{"RaiseFloor", func() (Floor, error) { return m.raiseFloor(missing, 1, 1, [32]byte{}, false) }},
		{"ConfirmFloor", func() (Floor, error) { return m.confirmFloor(missing, 1, false) }},
	} {
		got, err := test.call()
		t.Logf("%s of a missing floor: %+v, %v", test.name, got, err)
		if got != (Floor{}) || !errors.Is(err, ErrNoFloor) || errors.Is(err, ErrStale) {
			t.Fatalf("%s of a missing floor: %+v, %v, want zero floor and ErrNoFloor", test.name, got, err)
		}
	}
}

// modelTemplate is the installation used to start most orders with a
// database already present, so that an order need not spend a durable
// write on Init before it exercises the rest of the package. Every
// hundredth seed starts with no database, so Init's successful path is
// exercised too; the seed alone decides the starting state, so a printed
// seed repeats the same order.
type modelTemplate struct {
	installation Installation
	floor        Floor
	file         []byte
}

var modelTemplateDigest = [32]byte{
	0x6d, 0x6f, 0x64, 0x65, 0x6c, 0x2d, 0x74, 0x65,
	0x6d, 0x70, 0x6c, 0x61, 0x74, 0x65, 0x00, 0x01,
	0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
	0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
}

func newModelTemplate(t *testing.T) modelTemplate {
	t.Helper()
	dir := newFolder(t)
	ctx := context.Background()
	installation, _, err := Init(ctx, dir, 3)
	if err != nil {
		t.Fatalf("making the template: %v", err)
	}
	if installation.ID == ([32]byte{}) || installation.Epoch != 1 {
		t.Fatalf("the template installation is %+v, want a nonzero ID and epoch 1", installation)
	}
	store, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("opening the template: %v", err)
	}
	wantFloor := Floor{Value: 11, Digest: modelTemplateDigest, DigestKnown: true, Revision: 2, Epoch: 1}
	raised, err := store.RaiseFloor(ctx, FloorTrustSequence, 1, wantFloor.Value, wantFloor.Digest)
	if err != nil {
		_ = store.Close()
		t.Fatalf("raising the template floor: %v", err)
	}
	if raised != wantFloor {
		_ = store.Close()
		t.Fatalf("the template floor is %s, want %s", floorText(raised), floorText(wantFloor))
	}
	if err := store.Close(); err != nil {
		t.Fatalf("closing the template: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("reading the template database: %v", err)
	}
	return modelTemplate{installation: installation, floor: wantFloor, file: data}
}

// TestRandomOrdersMatchTheModel runs random orders of Init, Open, Restore
// and every Store method against real files and compares each answer, the
// kind of error, and what a fresh Open reads with the model above.
//
// CONTROLSTATE_MODEL_SEED=<n> runs only the order with seed n, to repeat a
// failure the test printed. CONTROLSTATE_MODEL_ORDERS=<n> runs n orders
// with seeds 1 to n, for a longer run.
func TestRandomOrdersMatchTheModel(t *testing.T) {
	seeds := modelRunSeeds(t)
	template := newModelTemplate(t)
	t.Logf("running %d random orders", len(seeds))
	counts := runModelOrders(t, seeds, template)
	t.Log("\n" + counts.table())
	constant := os.Getenv("CONTROLSTATE_MODEL_SEED") == "" && os.Getenv("CONTROLSTATE_MODEL_ORDERS") == ""
	if constant {
		if err := counts.check(); err != nil {
			t.Fatal(err)
		}
	}
}

func modelRunSeeds(t *testing.T) []int64 {
	t.Helper()
	if text, ok := os.LookupEnv("CONTROLSTATE_MODEL_SEED"); ok {
		seed, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			t.Fatalf("CONTROLSTATE_MODEL_SEED=%q: %v", text, err)
		}
		return []int64{seed}
	}
	if text, ok := os.LookupEnv("CONTROLSTATE_MODEL_ORDERS"); ok {
		count, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || count < 1 {
			t.Fatalf("CONTROLSTATE_MODEL_ORDERS=%q: want a positive number of orders", text)
		}
		seeds := make([]int64, count)
		for i := range seeds {
			seeds[i] = int64(i + 1)
		}
		return seeds
	}
	return modelOrderSeeds
}

type modelFailure struct {
	seed    int64
	initial string
	problem string
	trace   string
}

func runModelOrders(t *testing.T, seeds []int64, template modelTemplate) modelCounts {
	t.Helper()
	workers := 32
	if workers > len(seeds) {
		workers = len(seeds)
	}
	locals := make([]modelCounts, workers)
	jobs := make(chan int64)
	stop := make(chan struct{})
	var stopOnce sync.Once
	var mu sync.Mutex
	var first *modelFailure
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(counts *modelCounts) {
			defer wg.Done()
			dir, err := os.MkdirTemp("", "controlstate-model-")
			if err != nil {
				mu.Lock()
				if first == nil {
					first = &modelFailure{problem: fmt.Sprintf("making a temporary folder: %v", err)}
					stopOnce.Do(func() { close(stop) })
				}
				mu.Unlock()
				return
			}
			defer os.RemoveAll(dir)
			for seed := range jobs {
				select {
				case <-stop:
					return
				default:
				}
				// Every hundredth seed starts with no database; the rest
				// start from a copy of the template installation.
				present := seed%100 != 0
				if failure := runModelOrder(dir, seed, present, template, counts); failure != nil {
					mu.Lock()
					if first == nil {
						first = failure
						stopOnce.Do(func() { close(stop) })
					}
					mu.Unlock()
					return
				}
			}
		}(&locals[i])
	}
send:
	for _, seed := range seeds {
		select {
		case <-stop:
			break send
		case jobs <- seed:
		}
	}
	close(jobs)
	wg.Wait()
	if first != nil {
		t.Fatalf("seed %d: %s\ninitial: %s\noperations:\n%s", first.seed, first.problem, first.initial, first.trace)
	}
	var total modelCounts
	for i := range locals {
		for op := 0; op < 8; op++ {
			for out := 0; out < numOutcomes; out++ {
				total.counts[op][out] += locals[i].counts[op][out]
			}
		}
	}
	return total
}

func resetModelOrderDir(dir string, present bool, template []byte) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		err := os.Remove(filepath.Join(dir, FileName+suffix))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if present {
		if err := os.WriteFile(filepath.Join(dir, FileName), template, 0o600); err != nil {
			return err
		}
	}
	return nil
}

const (
	outcomeOK = iota
	outcomeOutOfRange
	outcomeNotFound
	outcomeExists
	outcomeHeld
	outcomeStale
	outcomeNotHigher
	outcomeClosed
	outcomeUnavailable
	numOutcomes
)

var modelOpNames = [...]string{"init", "open", "restore", "close", "installation", "floor", "raise", "confirm"}
var modelOutcomeNames = [...]string{"ok", "out_of_range", "not_found", "exists", "held", "stale", "not_higher", "closed", "unavailable"}
var modelKnownRefusals = map[int][]int{
	opInit: {outcomeOutOfRange, outcomeExists, outcomeUnavailable}, opOpen: {outcomeNotFound, outcomeHeld, outcomeUnavailable},
	opRestore: {outcomeOutOfRange, outcomeNotFound, outcomeHeld, outcomeUnavailable}, opInstallation: {outcomeClosed, outcomeUnavailable},
	opFloor: {outcomeClosed, outcomeUnavailable}, opRaise: {outcomeClosed, outcomeUnavailable, outcomeStale, outcomeNotHigher},
	opConfirm: {outcomeClosed, outcomeUnavailable, outcomeStale},
}

type modelCounts struct{ counts [8][numOutcomes]int64 }

var modelOutcomeIndex = map[string]int{
	"nil": outcomeOK, "floor out of range": outcomeOutOfRange, "ErrNotFound": outcomeNotFound,
	"ErrExists": outcomeExists, "ErrHeld": outcomeHeld, "ErrStale": outcomeStale,
	"ErrNotHigher": outcomeNotHigher, "ErrClosed": outcomeClosed, "ErrUnavailable": outcomeUnavailable,
}

func (c *modelCounts) add(op int, err error) {
	if out, ok := modelOutcomeIndex[modelErrorKind(err)]; ok {
		c.counts[op][out]++
	}
}
func (c *modelCounts) check() error {
	for op := 0; op < 8; op++ {
		if c.counts[op][outcomeOK] == 0 {
			return fmt.Errorf("%s never succeeded", modelOpNames[op])
		}
		for _, out := range modelKnownRefusals[op] {
			if c.counts[op][out] == 0 {
				return fmt.Errorf("%s never got %s", modelOpNames[op], modelOutcomeNames[out])
			}
		}
	}
	for _, op := range []int{opRaise, opConfirm, opRestore} {
		if c.counts[op][outcomeOK] < 100 {
			return fmt.Errorf("%s succeeded %d times, want at least 100", modelOpNames[op], c.counts[op][outcomeOK])
		}
	}
	return nil
}
func (c *modelCounts) table() string {
	b := "operation outcome counts:"
	for op := 0; op < 8; op++ {
		b += "\n" + modelOpNames[op] + ":"
		for out, count := range c.counts[op] {
			if count > 0 {
				b += fmt.Sprintf(" %s=%d", modelOutcomeNames[out], count)
			}
		}
	}
	return b
}

type modelRunner struct {
	dir       string
	seed      int64
	initial   string
	m         stateModel
	haveStore bool
	store     Store
	wantID    [32]byte
	trace     []string
	counts    *modelCounts
	ctx       context.Context
	ended     context.Context
}

func runModelOrder(dir string, seed int64, present bool, template modelTemplate, counts *modelCounts) *modelFailure {
	if err := resetModelOrderDir(dir, present, template.file); err != nil {
		return &modelFailure{seed: seed, problem: fmt.Sprintf("resetting the state folder: %v", err)}
	}
	r := &modelRunner{
		dir:    dir,
		seed:   seed,
		counts: counts,
		ctx:    context.Background(),
		trace:  make([]string, 0, 61),
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	r.ended = ended
	if present {
		r.m = stateModel{
			present: true,
			epoch:   1,
			floors:  map[FloorName]Floor{FloorTrustSequence: template.floor},
		}
		r.wantID = template.installation.ID
		r.initial = fmt.Sprintf("database present, epoch 1, floor %s", floorText(template.floor))
	} else {
		r.m = stateModel{floors: map[FloorName]Floor{}}
		r.initial = "no database"
	}
	defer func() {
		if r.store != nil {
			_ = r.store.Close()
		}
	}()

	rng := rand.New(rand.NewSource(seed))
	count := 30 + rng.Intn(31)
	for i := 0; i < count; i++ {
		if err := r.step(rng, i+1); err != nil {
			return &modelFailure{
				seed:    seed,
				initial: r.initial,
				problem: err.Error(),
				trace:   strings.Join(r.trace, "\n"),
			}
		}
		if err := r.verifyFiles(i + 1); err != nil {
			return &modelFailure{
				seed:    seed,
				initial: r.initial,
				problem: err.Error(),
				trace:   strings.Join(r.trace, "\n"),
			}
		}
	}
	return nil
}

func (r *modelRunner) contextFor(ended bool) context.Context {
	if ended {
		return r.ended
	}
	return r.ctx
}

func (r *modelRunner) record(index int, format string, args ...any) {
	r.trace = append(r.trace, fmt.Sprintf("%2d: %s", index, fmt.Sprintf(format, args...)))
}

func contextName(ended bool) string {
	if ended {
		return "ended"
	}
	return "active"
}

func floorText(floor Floor) string {
	return fmt.Sprintf("{Value:%d Digest:%x DigestKnown:%t Revision:%d Epoch:%d}",
		floor.Value, floor.Digest, floor.DigestKnown, floor.Revision, floor.Epoch)
}

func checkFloor(got, want Floor) error {
	if got != want {
		return fmt.Errorf("floor: got %s, want %s", floorText(got), floorText(want))
	}
	return nil
}

func (r *modelRunner) checkInstallation(got Installation, wantEpoch int64, newID bool) error {
	if got.ID == ([32]byte{}) {
		return errors.New("installation ID is zero")
	}
	if newID && r.wantID == ([32]byte{}) {
		r.wantID = got.ID
	} else if got.ID != r.wantID {
		return fmt.Errorf("installation ID: got %x, want %x", got.ID, r.wantID)
	}
	if got.Epoch != wantEpoch {
		return fmt.Errorf("installation epoch: got %d, want %d", got.Epoch, wantEpoch)
	}
	return nil
}

func (r *modelRunner) verifyFiles(index int) error {
	at := fmt.Sprintf("after operation %d", index)
	if r.m.isOpen {
		if r.store == nil {
			return fmt.Errorf("%s: model says open but the test holds no store", at)
		}
		second, err := Open(r.ctx, r.dir)
		if err == nil {
			_ = second.Close()
			return fmt.Errorf("%s: fresh Open while open succeeded, want ErrHeld", at)
		}
		if !errors.Is(err, ErrHeld) {
			return fmt.Errorf("%s: fresh Open while open: %v, want ErrHeld", at, err)
		}
		installation, err := r.store.Installation(r.ctx)
		if err != nil {
			return fmt.Errorf("%s: reading the open store's installation: %v", at, err)
		}
		if err := r.checkInstallation(installation, r.m.epoch, false); err != nil {
			return fmt.Errorf("%s: %v", at, err)
		}
		floor, err := r.store.Floor(r.ctx, FloorTrustSequence)
		if err != nil {
			return fmt.Errorf("%s: reading the open store's floor: %v", at, err)
		}
		if err := checkFloor(floor, r.m.floors[FloorTrustSequence]); err != nil {
			return fmt.Errorf("%s: %v", at, err)
		}
		return nil
	}
	if !r.m.present {
		store, err := Open(r.ctx, r.dir)
		if err == nil {
			_ = store.Close()
			return fmt.Errorf("%s: fresh Open of an absent database succeeded, want ErrNotFound", at)
		}
		if !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%s: fresh Open of an absent database: %v, want ErrNotFound", at, err)
		}
		return nil
	}
	store, err := Open(r.ctx, r.dir)
	if err != nil {
		return fmt.Errorf("%s: fresh Open of a closed database: %v", at, err)
	}
	defer store.Close()
	installation, err := store.Installation(r.ctx)
	if err != nil {
		return fmt.Errorf("%s: fresh Open's installation: %v", at, err)
	}
	if err := r.checkInstallation(installation, r.m.epoch, false); err != nil {
		return fmt.Errorf("%s: fresh Open: %v", at, err)
	}
	floor, err := store.Floor(r.ctx, FloorTrustSequence)
	if err != nil {
		return fmt.Errorf("%s: fresh Open's floor: %v", at, err)
	}
	if err := checkFloor(floor, r.m.floors[FloorTrustSequence]); err != nil {
		return fmt.Errorf("%s: fresh Open: %v", at, err)
	}
	return nil
}

const (
	opInit = iota
	opOpen
	opRestore
	opClose
	opInstallation
	opFloor
	opRaise
	opConfirm
)

func chooseModelOp(rng *rand.Rand, present, haveStore, isOpen bool) int {
	var weights [8]int
	switch {
	case !present:
		weights[opInit] = 600
		weights[opOpen] = 200
		weights[opRestore] = 200
	case !haveStore:
		weights[opOpen] = 920
		weights[opInit] = 60
		weights[opRestore] = 20
	case isOpen:
		weights[opOpen] = 80
		weights[opInit] = 60
		weights[opRestore] = 120
		weights[opClose] = 120
		weights[opInstallation] = 205
		weights[opFloor] = 315
		weights[opRaise] = 60
		weights[opConfirm] = 40
	default:
		weights[opOpen] = 480
		weights[opInit] = 60
		weights[opRestore] = 65
		weights[opClose] = 60
		weights[opInstallation] = 80
		weights[opFloor] = 225
		weights[opRaise] = 10
		weights[opConfirm] = 20
	}
	total := 0
	for _, weight := range weights {
		total += weight
	}
	n := rng.Intn(total)
	for kind, weight := range weights {
		if n < weight {
			return kind
		}
		n -= weight
	}
	return opOpen
}

func modelEnded(rng *rand.Rand) bool {
	return rng.Intn(100) < 12
}

func modelDigest(rng *rand.Rand) [32]byte {
	var digest [32]byte
	_, _ = rng.Read(digest[:])
	return digest
}

func modelTrustFloorValue(rng *rand.Rand, m *stateModel) int64 {
	if rng.Intn(100) < 5 {
		switch rng.Intn(3) {
		case 0:
			return -1
		case 1:
			return modelMaxTrustFloor + 1
		default:
			return math.MaxInt64
		}
	}
	choices := []int64{0, 1, 2, 3, 5, 7, 10, 99, 1000, 1 << 20, 1 << 40, 1 << 52, modelMaxTrustFloor}
	if m.present {
		value := m.floors[FloorTrustSequence].Value
		choices = append(choices, value)
		if value > 0 {
			choices = append(choices, value-1, value/2)
		}
		if value < math.MaxInt64 {
			choices = append(choices, value+1)
		}
	}
	return choices[rng.Intn(len(choices))]
}

func modelRaiseValue(rng *rand.Rand, m *stateModel, rightRevision bool) int64 {
	value := m.floors[FloorTrustSequence].Value
	if rightRevision {
		switch n := rng.Intn(100); {
		case n < 55:
			add := int64(1 + rng.Intn(9))
			if value > math.MaxInt64-add {
				return math.MaxInt64
			}
			return value + add
		case n < 65:
			r := rng.Intn(4)
			if r == 1 {
				if value <= math.MaxInt64/2 {
					return value * 2
				}
				return math.MaxInt64
			}
			jump := [...]int64{1000, 0, 1 << 20, 1 << 40}[r]
			if value > math.MaxInt64-jump {
				return math.MaxInt64
			}
			return value + jump
		case n < 80:
			return value
		default:
			if value <= 0 {
				return 0
			}
			if rng.Intn(2) == 0 {
				return value - 1
			}
			return rng.Int63n(value)
		}
	}
	switch n := rng.Intn(100); {
	case n < 20:
		return value
	case n < 40:
		if value <= 0 {
			return 0
		}
		if rng.Intn(2) == 0 {
			return value - 1
		}
		return rng.Int63n(value)
	case n < 65:
		if value >= math.MaxInt64 {
			return math.MaxInt64
		}
		add := int64(1 + rng.Intn(10))
		if value > math.MaxInt64-add {
			return math.MaxInt64
		}
		return value + add
	case n < 85:
		pool := []int64{1 << 20, 1 << 40, 1 << 52, modelMaxTrustFloor, math.MaxInt64}
		return pool[rng.Intn(len(pool))]
	default:
		pool := []int64{0, 1, 2, 3, 5, 7, 10, 42, 100, 1000}
		return pool[rng.Intn(len(pool))]
	}
}

func modelRaiseRevision(rng *rand.Rand, m *stateModel) int64 {
	revision := m.floors[FloorTrustSequence].Revision
	switch n := rng.Intn(1000); {
	case n < 500:
		return revision
	case n < 600:
		if revision > 1 {
			return revision - 1
		}
		return 0
	case n < 700:
		return revision + 1
	case n < 800:
		return 0
	case n < 900:
		return revision + 2 + int64(rng.Intn(20))
	default:
		return 1<<40 + int64(rng.Intn(1000))
	}
}

func modelConfirmRevision(rng *rand.Rand, m *stateModel) int64 {
	revision := m.floors[FloorTrustSequence].Revision
	switch n := rng.Intn(1000); {
	case n < 500:
		return revision
	case n < 600:
		if revision > 1 {
			return revision - 1
		}
		return 0
	case n < 700:
		return revision + 1
	case n < 800:
		return 0
	case n < 900:
		return revision + 2 + int64(rng.Intn(20))
	default:
		return 1<<40 + int64(rng.Intn(1000))
	}
}

func (r *modelRunner) step(rng *rand.Rand, index int) error {
	kind := chooseModelOp(rng, r.m.present, r.haveStore, r.m.isOpen)
	switch kind {
	case opInit:
		trustFloor := modelTrustFloorValue(rng, &r.m)
		ended := modelEnded(rng)
		if !r.m.present && rng.Intn(2) == 0 {
			ended = true
		}
		r.record(index, "init(trustFloor=%d, ctx=%s)", trustFloor, contextName(ended))
		wantInstallation, wantFloor, wantErr := r.m.init(trustFloor, ended)
		gotInstallation, gotFloor, err := Init(r.contextFor(ended), r.dir, trustFloor)
		if err := modelMatchError(err, wantErr); err != nil {
			return fmt.Errorf("init: %v", err)
		}
		r.counts.add(kind, wantErr)
		if wantErr != nil {
			if gotInstallation != (Installation{}) || gotFloor != (Floor{}) {
				return fmt.Errorf("init refused but returned installation %+v and floor %s", gotInstallation, floorText(gotFloor))
			}
			return nil
		}
		if err := checkFloor(gotFloor, wantFloor); err != nil {
			return fmt.Errorf("init: %v", err)
		}
		if err := r.checkInstallation(gotInstallation, wantInstallation.Epoch, true); err != nil {
			return fmt.Errorf("init: %v", err)
		}
	case opOpen:
		ended := modelEnded(rng)
		r.record(index, "open(ctx=%s)", contextName(ended))
		wantErr := r.m.open(ended)
		store, err := Open(r.contextFor(ended), r.dir)
		if err := modelMatchError(err, wantErr); err != nil {
			if store != nil {
				_ = store.Close()
			}
			return fmt.Errorf("open: %v", err)
		}
		r.counts.add(kind, wantErr)
		if wantErr == nil {
			if store == nil {
				return errors.New("open returned no store and no error")
			}
			r.store = store
			r.haveStore = true
		} else if store != nil {
			_ = store.Close()
			return fmt.Errorf("open refused with %s but returned a store", modelErrorKind(wantErr))
		}
	case opRestore:
		trustFloor := modelTrustFloorValue(rng, &r.m)
		ended := modelEnded(rng)
		r.record(index, "restore(trustFloor=%d, ctx=%s)", trustFloor, contextName(ended))
		wantBefore, wantAfter, wantInstallation, wantErr := r.m.restore(trustFloor, ended)
		gotBefore, gotAfter, gotInstallation, err := Restore(r.contextFor(ended), r.dir, trustFloor)
		if err := modelMatchError(err, wantErr); err != nil {
			return fmt.Errorf("restore: %v", err)
		}
		r.counts.add(kind, wantErr)
		if wantErr != nil {
			if gotBefore != (Floor{}) || gotAfter != (Floor{}) || gotInstallation != (Installation{}) {
				return fmt.Errorf("restore refused but returned before %s after %s installation %+v",
					floorText(gotBefore), floorText(gotAfter), gotInstallation)
			}
			return nil
		}
		if err := checkFloor(gotBefore, wantBefore); err != nil {
			return fmt.Errorf("restore before: %v", err)
		}
		if err := checkFloor(gotAfter, wantAfter); err != nil {
			return fmt.Errorf("restore after: %v", err)
		}
		if err := r.checkInstallation(gotInstallation, wantInstallation.Epoch, false); err != nil {
			return fmt.Errorf("restore: %v", err)
		}
	case opClose:
		r.record(index, "close()")
		wantErr := r.m.close()
		if r.store == nil {
			return errors.New("close: no store was ever opened")
		}
		err := r.store.Close()
		if err := modelMatchError(err, wantErr); err != nil {
			return fmt.Errorf("close: %v", err)
		}
		r.counts.add(kind, wantErr)
	case opInstallation:
		ended := modelEnded(rng)
		r.record(index, "installation(ctx=%s)", contextName(ended))
		wantInstallation, wantErr := r.m.installation(ended)
		if r.store == nil {
			return errors.New("installation: no store was ever opened")
		}
		gotInstallation, err := r.store.Installation(r.contextFor(ended))
		if err := modelMatchError(err, wantErr); err != nil {
			return fmt.Errorf("installation: %v", err)
		}
		r.counts.add(kind, wantErr)
		if wantErr != nil {
			if gotInstallation != (Installation{}) {
				return fmt.Errorf("installation refused with %s but returned %+v", modelErrorKind(wantErr), gotInstallation)
			}
			return nil
		}
		if err := r.checkInstallation(gotInstallation, wantInstallation.Epoch, false); err != nil {
			return fmt.Errorf("installation: %v", err)
		}
	case opFloor:
		ended := modelEnded(rng)
		r.record(index, "floor(name=%s, ctx=%s)", FloorTrustSequence, contextName(ended))
		wantFloor, wantErr := r.m.floor(FloorTrustSequence, ended)
		if r.store == nil {
			return errors.New("floor: no store was ever opened")
		}
		gotFloor, err := r.store.Floor(r.contextFor(ended), FloorTrustSequence)
		if err := modelMatchError(err, wantErr); err != nil {
			return fmt.Errorf("floor: %v", err)
		}
		r.counts.add(kind, wantErr)
		if err := checkFloor(gotFloor, wantFloor); err != nil {
			return fmt.Errorf("floor: %v", err)
		}
	case opRaise:
		expectedRevision := modelRaiseRevision(rng, &r.m)
		rightRevision := expectedRevision == r.m.floors[FloorTrustSequence].Revision
		value := modelRaiseValue(rng, &r.m, rightRevision)
		digest := modelDigest(rng)
		ended := modelEnded(rng)
		r.record(index, "raiseFloor(expectedRevision=%d, value=%d, digest=%x, ctx=%s)",
			expectedRevision, value, digest, contextName(ended))
		wantFloor, wantErr := r.m.raiseFloor(FloorTrustSequence, expectedRevision, value, digest, ended)
		if r.store == nil {
			return errors.New("raiseFloor: no store was ever opened")
		}
		gotFloor, err := r.store.RaiseFloor(r.contextFor(ended), FloorTrustSequence, expectedRevision, value, digest)
		if err := modelMatchError(err, wantErr); err != nil {
			return fmt.Errorf("raiseFloor: %v", err)
		}
		r.counts.add(kind, wantErr)
		if err := checkFloor(gotFloor, wantFloor); err != nil {
			return fmt.Errorf("raiseFloor: %v", err)
		}
	case opConfirm:
		expectedRevision := modelConfirmRevision(rng, &r.m)
		ended := modelEnded(rng)
		r.record(index, "confirmFloor(expectedRevision=%d, ctx=%s)", expectedRevision, contextName(ended))
		wantFloor, wantErr := r.m.confirmFloor(FloorTrustSequence, expectedRevision, ended)
		if r.store == nil {
			return errors.New("confirmFloor: no store was ever opened")
		}
		gotFloor, err := r.store.ConfirmFloor(r.contextFor(ended), FloorTrustSequence, expectedRevision)
		if err := modelMatchError(err, wantErr); err != nil {
			return fmt.Errorf("confirmFloor: %v", err)
		}
		r.counts.add(kind, wantErr)
		if err := checkFloor(gotFloor, wantFloor); err != nil {
			return fmt.Errorf("confirmFloor: %v", err)
		}
	}
	return nil
}
