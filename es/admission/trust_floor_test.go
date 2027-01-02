package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

// newTestStateDir makes a folder with a new installation database, its
// trust floor at 0, for one Service.
func newTestStateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlstate.Init(context.Background(), dir, 0); err != nil {
		t.Fatalf("make the test installation database: %v", err)
	}
	return dir
}

// holdAcceptedTrust gives a Service made by hand the state that startup
// leaves when it accepts trust under sequence: those lists, and a floor at
// that sequence naming them.
func holdAcceptedTrust(t *testing.T, s *Service, trust egscontract.RuntimeTrustPolicy, sequence int64) {
	t.Helper()
	lists, err := trustListsDigest(trust)
	if err != nil {
		t.Fatalf("encode the held trust lists: %v", err)
	}
	accepted := snapshotRuntimeTrustModel(trust)
	s.trustModel, s.trustModelSequence = &accepted, sequence
	s.trustSequence, s.trustLists, s.trustListsKnown = sequence, lists, true
}

// startFresh gives a Service made by hand the state of a process that has
// not read any trust yet, over a floor of 0 that names no lists.
func startFresh(s *Service) {
	s.trustModel, s.trustModelSequence = nil, 0
	s.trustSequence, s.trustLists, s.trustListsKnown, s.trustFloorRevision, s.trustFloorStale = 0, [32]byte{}, false, 0, false
	s.trustFloorUnconfirmed = false
}

// stopped closes s as an ES that stops closes its Service, so that the next
// NewService on the same installation database starts like a restarted ES:
// the database admits one ES at a time.
func stopped(t *testing.T, s *Service) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatalf("close the Service: %v", err)
	}
}

// attachTrustFloor gives a Service made by hand the installation database in
// dir as its trust floor, as NewService does. Trust the Service already holds
// under a sequence above the stored floor is stored first, as startup would
// have stored it; otherwise the Service takes the stored floor, as a
// restarted process reads it.
func attachTrustFloor(t *testing.T, s *Service, dir string) {
	t.Helper()
	ctx := context.Background()
	store, err := controlstate.Open(ctx, dir)
	if err != nil {
		t.Fatalf("open the test installation database: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	floor, err := store.Floor(ctx, controlstate.FloorTrustSequence)
	if err != nil {
		t.Fatal(err)
	}
	if s.trustListsKnown && s.trustSequence > floor.Value {
		if floor, err = store.RaiseFloor(ctx, controlstate.FloorTrustSequence, floor.Revision, s.trustSequence, s.trustLists); err != nil {
			t.Fatal(err)
		}
	}
	s.trustFloor = store
	s.setTrustFloor(floor)
}

// faultyTrustFloor is a trust floor port whose writes and reads can fail.
// stored is the floor as stored; raiseErr fails the next raise, and with
// storeAnyway the raise is stored all the same (a commit whose outcome ES
// cannot know); floorErr fails reads.
type faultyTrustFloor struct {
	stored      controlstate.Floor
	raiseErr    error
	storeAnyway bool
	floorErr    error
	raises      []controlstate.Floor
	reads       int
	// confirmErr fails the next confirm, which with confirmStoreAnyway is
	// stored all the same; confirms holds the revision of each confirm.
	confirmErr         error
	confirmStoreAnyway bool
	confirms           []int64
}

func (f *faultyTrustFloor) Installation(context.Context) (controlstate.Installation, error) {
	return controlstate.Installation{Epoch: 1}, nil
}

func (f *faultyTrustFloor) Floor(context.Context, controlstate.FloorName) (controlstate.Floor, error) {
	f.reads++
	if f.floorErr != nil {
		return controlstate.Floor{}, f.floorErr
	}
	return f.stored, nil
}

func (f *faultyTrustFloor) RaiseFloor(_ context.Context, _ controlstate.FloorName, expectedRevision, value int64, digest [32]byte) (controlstate.Floor, error) {
	next := controlstate.Floor{Value: value, Digest: digest, DigestKnown: true, Revision: f.stored.Revision + 1, Epoch: f.stored.Epoch}
	f.raises = append(f.raises, controlstate.Floor{Value: value, Digest: digest, DigestKnown: true, Revision: expectedRevision})
	switch {
	case expectedRevision != f.stored.Revision:
		return controlstate.Floor{}, controlstate.ErrStale
	case value <= f.stored.Value:
		return controlstate.Floor{}, controlstate.ErrNotHigher
	case f.raiseErr != nil:
		err := f.raiseErr
		f.raiseErr = nil
		if f.storeAnyway {
			f.stored = next
		}
		return controlstate.Floor{}, err
	}
	f.stored = next
	return next, nil
}

func (f *faultyTrustFloor) ConfirmFloor(_ context.Context, _ controlstate.FloorName, expectedRevision int64) (controlstate.Floor, error) {
	f.confirms = append(f.confirms, expectedRevision)
	if expectedRevision != f.stored.Revision {
		return controlstate.Floor{}, controlstate.ErrStale
	}
	next := f.stored
	next.Revision++
	if f.confirmErr != nil {
		err := f.confirmErr
		f.confirmErr = nil
		if f.confirmStoreAnyway {
			f.stored = next
		}
		return controlstate.Floor{}, err
	}
	f.stored = next
	return next, nil
}

func (f *faultyTrustFloor) Close() error { return nil }

// The trust floor's one rule, with a port whose writes fail: an answer is
// used only once its sequence is stored, a failed or unknown write refuses
// and makes the Service read the stored floor again before it judges the
// next answer, and an unreadable floor refuses every answer.
func TestTrustFloorStoresAHigherSequenceBeforeUseAndRereadsAfterAFault(t *testing.T) {
	ctx := context.Background()
	lists := func(name string) [32]byte { return sha256.Sum256([]byte(name)) }
	start := controlstate.Floor{Value: 3, Digest: lists("three"), DigestKnown: true, Revision: 5, Epoch: 1}
	service := func(t *testing.T) (*Service, *faultyTrustFloor) {
		t.Helper()
		port := &faultyTrustFloor{stored: start}
		s := &Service{trustFloor: port}
		s.setTrustFloor(start)
		return s, port
	}
	held := func(t *testing.T, s *Service, value int64, digest [32]byte, known bool, revision int64) {
		t.Helper()
		if s.trustSequence != value || s.trustLists != digest || s.trustListsKnown != known || s.trustFloorRevision != revision {
			t.Fatalf("the Service holds floor %d lists %x known %t revision %d, want %d %x %t %d",
				s.trustSequence, s.trustLists[:4], s.trustListsKnown, s.trustFloorRevision, value, digest[:4], known, revision)
		}
	}
	refused := func(t *testing.T, err error, kind error, text string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), text) || (kind != nil && !errors.Is(err, kind)) {
			t.Fatalf("got %v, want a refusal with %q", err, text)
		}
		for _, other := range []error{errTrustOlderThanFloor, errTrustFloorUnreadable, errTrustFloorUnconfirmed} {
			if other != kind && errors.Is(err, other) {
				t.Fatalf("%v is also %v", err, other)
			}
		}
	}

	t.Run("the floor's own sequence and lists pass without a write", func(t *testing.T) {
		s, port := service(t)
		if err := s.holdTrustFloor(ctx, 3, lists("three")); err != nil || len(port.raises) != 0 {
			t.Fatalf("err %v, raises %d", err, len(port.raises))
		}
	})
	t.Run("lower, other lists and a floor without lists refuse without a write", func(t *testing.T) {
		s, port := service(t)
		refused(t, s.holdTrustFloor(ctx, 2, lists("three")), errTrustOlderThanFloor, "older than sequence 3, ES's trust floor")
		refused(t, s.holdTrustFloor(ctx, 3, lists("other")), nil, "other trust lists under sequence 3")
		s.trustListsKnown = false
		refused(t, s.holdTrustFloor(ctx, 3, lists("three")), nil, "names no lists")
		if len(port.raises) != 0 || port.reads != 0 {
			t.Fatalf("refusals wrote %d times and read %d times", len(port.raises), port.reads)
		}
	})
	t.Run("a higher sequence is stored under the held revision first", func(t *testing.T) {
		s, port := service(t)
		if err := s.holdTrustFloor(ctx, 4, lists("four")); err != nil {
			t.Fatal(err)
		}
		if len(port.raises) != 1 || port.raises[0] != (controlstate.Floor{Value: 4, Digest: lists("four"), DigestKnown: true, Revision: 5}) {
			t.Fatalf("raises %+v", port.raises)
		}
		held(t, s, 4, lists("four"), true, 6)
	})
	for _, fault := range []struct {
		name     string
		err      error
		stored   bool
		rereadOK bool
	}{
		{"a refused write", controlstate.ErrUnavailable, false, true},
		{"a write whose commit is unknown and was not stored", controlstate.ErrCommitUnknown, false, true},
		{"a refused write and an unreadable floor", controlstate.ErrUnavailable, false, false},
	} {
		t.Run(fault.name, func(t *testing.T) {
			s, port := service(t)
			port.raiseErr, port.storeAnyway = fault.err, fault.stored
			refused(t, s.holdTrustFloor(ctx, 4, lists("four")), nil, "store trust sequence 4 as ES's trust floor")
			held(t, s, 3, lists("three"), true, 5)
			if !s.trustFloorStale || port.reads != 0 {
				t.Fatalf("stale %t reads %d after the fault", s.trustFloorStale, port.reads)
			}
			if !fault.rereadOK {
				port.floorErr = controlstate.ErrUnavailable
				refused(t, s.holdTrustFloor(ctx, 3, lists("three")), errTrustFloorUnreadable, "read ES's trust floor again")
				if !s.trustFloorStale || len(port.raises) != 1 {
					t.Fatalf("stale %t raises %d with an unreadable floor", s.trustFloorStale, len(port.raises))
				}
				port.floorErr = nil
			}
			// The next answer under sequence 4 is judged against the floor
			// read again: stored before, it passes without a write; not
			// stored, it is stored now under the revision read again.
			if err := s.holdTrustFloor(ctx, 4, lists("four")); err != nil {
				t.Fatal(err)
			}
			held(t, s, 4, lists("four"), true, 6)
			if s.trustFloorStale {
				t.Fatal("the Service stays stale after it read the floor again")
			}
			if want := map[bool]int{true: 1, false: 2}[fault.stored]; len(port.raises) != want {
				t.Fatalf("raises %d, want %d", len(port.raises), want)
			}
		})
	}
}

// RT2-5 (red-team 02 of ES #160): after a raise whose commit is unknown, the
// floor read back is what this process can see, which a disk error can
// leave apart from what the disk holds. Until a later raise commits, no
// answer under that floor's own sequence is accepted, however often it is
// sent, whether the unknown raise was stored or not; an older one is refused
// as before, and a higher one is stored and then accepted, which ends it. A
// write that failed with a known outcome leaves the floor confirmed.
func TestTrustFloorAfterAWriteOfUnknownOutcomeAcceptsNothingUnderTheFloorReadBack(t *testing.T) {
	ctx := context.Background()
	lists := func(name string) [32]byte { return sha256.Sum256([]byte(name)) }
	start := controlstate.Floor{Value: 3, Digest: lists("three"), DigestKnown: true, Revision: 5, Epoch: 1}
	service := func(t *testing.T, raiseErr error, stored bool) (*Service, *faultyTrustFloor) {
		t.Helper()
		port := &faultyTrustFloor{stored: start, raiseErr: raiseErr, storeAnyway: stored}
		s := &Service{trustFloor: port}
		s.cfg.State.Dir = "/srv/es-state"
		s.setTrustFloor(start)
		return s, port
	}
	refusedAs := func(t *testing.T, err error, kind error, texts ...string) {
		t.Helper()
		if err == nil || (kind != nil && !errors.Is(err, kind)) {
			t.Fatalf("got %v, want a refusal of kind %v", err, kind)
		}
		for _, text := range texts {
			if !strings.Contains(err.Error(), text) {
				t.Fatalf("%q does not say %q", err.Error(), text)
			}
		}
		for _, other := range []error{errTrustOlderThanFloor, errTrustFloorUnreadable, errTrustFloorUnconfirmed} {
			if other != kind && errors.Is(err, other) {
				t.Fatalf("%v is also %v", err, other)
			}
		}
	}
	unknownRaise := func(t *testing.T, s *Service) {
		t.Helper()
		refusedAs(t, s.holdTrustFloor(ctx, 4, lists("four")), nil, "store trust sequence 4 as ES's trust floor",
			"the outcome of the write is unknown", "the disk under state.dir /srv/es-state may not have stored it",
			"check that disk, then restart ES")
		if !s.trustFloorStale || !s.trustFloorUnconfirmed {
			t.Fatalf("stale %t unconfirmed %t after a raise whose commit is unknown", s.trustFloorStale, s.trustFloorUnconfirmed)
		}
	}
	unconfirmed := func(t *testing.T, s *Service, sequence int64, digest [32]byte) {
		t.Helper()
		refusedAs(t, s.holdTrustFloor(ctx, sequence, digest), errTrustFloorUnconfirmed,
			fmt.Sprintf("ES's trust floor, sequence %d, is not confirmed on disk since a write to the installation database in state.dir /srv/es-state failed or ended with an unknown outcome", sequence),
			"check that disk, then restart ES")
	}

	t.Run("stored: the floor read back refuses its own sequence until a higher one is stored", func(t *testing.T) {
		s, port := service(t, controlstate.ErrCommitUnknown, true)
		unknownRaise(t, s)
		for range 3 {
			unconfirmed(t, s, 4, lists("four"))
		}
		if port.reads != 1 || len(port.raises) != 1 || s.trustSequence != 4 || s.trustFloorRevision != 6 || !s.trustFloorUnconfirmed {
			t.Fatalf("reads %d raises %d floor %d revision %d unconfirmed %t", port.reads, len(port.raises), s.trustSequence, s.trustFloorRevision, s.trustFloorUnconfirmed)
		}
		refusedAs(t, s.holdTrustFloor(ctx, 3, lists("three")), errTrustOlderThanFloor, "older than sequence 4, ES's trust floor")
		if err := s.holdTrustFloor(ctx, 5, lists("five")); err != nil {
			t.Fatalf("a higher sequence after the unknown raise: %v", err)
		}
		if len(port.raises) != 2 || port.raises[1].Revision != 6 || s.trustSequence != 5 || s.trustFloorUnconfirmed {
			t.Fatalf("raises %+v floor %d unconfirmed %t", port.raises, s.trustSequence, s.trustFloorUnconfirmed)
		}
		if err := s.holdTrustFloor(ctx, 5, lists("five")); err != nil || len(port.raises) != 2 {
			t.Fatalf("control: the stored floor's own sequence after the raise committed: %v, raises %d", err, len(port.raises))
		}
	})
	t.Run("not stored: the older floor read back refuses its own sequence too", func(t *testing.T) {
		s, port := service(t, controlstate.ErrCommitUnknown, false)
		unknownRaise(t, s)
		unconfirmed(t, s, 3, lists("three"))
		if port.reads != 1 || s.trustSequence != 3 || s.trustFloorRevision != 5 {
			t.Fatalf("reads %d floor %d revision %d", port.reads, s.trustSequence, s.trustFloorRevision)
		}
		if err := s.holdTrustFloor(ctx, 4, lists("four")); err != nil || s.trustFloorUnconfirmed {
			t.Fatalf("sequence 4 stored again under the revision read back: %v, unconfirmed %t", err, s.trustFloorUnconfirmed)
		}
		if len(port.raises) != 2 || port.raises[1].Revision != 5 {
			t.Fatalf("raises %+v", port.raises)
		}
	})
	t.Run("a higher sequence whose raise fails again keeps the floor unconfirmed", func(t *testing.T) {
		s, port := service(t, controlstate.ErrCommitUnknown, true)
		unknownRaise(t, s)
		port.raiseErr, port.storeAnyway = controlstate.ErrUnavailable, false
		refusedAs(t, s.holdTrustFloor(ctx, 5, lists("five")), nil, "store trust sequence 5 as ES's trust floor")
		unconfirmed(t, s, 4, lists("four"))
	})
	t.Run("a write that failed with a known outcome leaves the floor confirmed", func(t *testing.T) {
		s, port := service(t, controlstate.ErrUnavailable, false)
		err := s.holdTrustFloor(ctx, 4, lists("four"))
		refusedAs(t, err, nil, "store trust sequence 4 as ES's trust floor")
		if strings.Contains(err.Error(), "check that disk") || s.trustFloorUnconfirmed {
			t.Fatalf("a refused write reads as one of unknown outcome: %v, unconfirmed %t", err, s.trustFloorUnconfirmed)
		}
		if err := s.holdTrustFloor(ctx, 3, lists("three")); err != nil || port.reads != 1 {
			t.Fatalf("the floor's own sequence after a refused write: %v, reads %d", err, port.reads)
		}
	})
}

// RT3-1 and RT3-2 of red-team 03 of ES #160. At start ES writes the floor it
// read again before it trusts it. A confirm that commits makes the floor
// trusted at its own sequence. A confirm that fails, whatever its outcome,
// leaves the floor read back unconfirmed: no answer under its own sequence
// is accepted until a higher one is stored, and the floor is read again
// before the next answer is judged.
func TestAStartWhoseConfirmFailsAcceptsNothingUnderTheFloorReadBack(t *testing.T) {
	ctx := context.Background()
	lists := func(name string) [32]byte { return sha256.Sum256([]byte(name)) }
	start := controlstate.Floor{Value: 3, Digest: lists("three"), DigestKnown: true, Revision: 5, Epoch: 1}
	// confirmTrustFloor sets the floor's state itself, whatever the Service
	// held before: a Service that held its floor confirmed starts a failed
	// confirm, and one that held it unconfirmed, as NewService makes it,
	// starts one that commits.
	started := func(t *testing.T, confirmErr error, stored bool) (*Service, *faultyTrustFloor) {
		t.Helper()
		port := &faultyTrustFloor{stored: start, confirmErr: confirmErr, confirmStoreAnyway: stored}
		s := &Service{trustFloor: port, trustFloorUnconfirmed: confirmErr == nil}
		s.cfg.State.Dir = "/srv/es-state"
		s.setTrustFloor(start)
		s.confirmTrustFloor(ctx)
		if len(port.confirms) != 1 || port.confirms[0] != 5 {
			t.Fatalf("the start confirmed at revisions %v, want [5]", port.confirms)
		}
		return s, port
	}

	t.Run("a confirm that commits trusts the floor at its own sequence", func(t *testing.T) {
		logs := captureLog(t)
		s, port := started(t, nil, false)
		if strings.Contains(logs.String(), "could not write its trust floor") {
			t.Fatalf("a confirm that committed logged %q", logs.String())
		}
		if s.trustFloorUnconfirmed || s.trustFloorStale || s.trustFloorRevision != 6 || s.trustSequence != 3 {
			t.Fatalf("unconfirmed %t stale %t revision %d floor %d", s.trustFloorUnconfirmed, s.trustFloorStale, s.trustFloorRevision, s.trustSequence)
		}
		if err := s.holdTrustFloor(ctx, 3, lists("three")); err != nil || port.reads != 0 || len(port.raises) != 0 {
			t.Fatalf("the floor's own sequence after a confirm: %v, reads %d, raises %d", err, port.reads, len(port.raises))
		}
	})
	for _, c := range []struct {
		name     string
		err      error
		stored   bool
		revision int64
	}{
		{"a confirm of unknown outcome that was stored", controlstate.ErrCommitUnknown, true, 6},
		{"a confirm of unknown outcome that was not stored", controlstate.ErrCommitUnknown, false, 5},
		{"a confirm that failed with a known outcome", controlstate.ErrUnavailable, false, 5},
	} {
		t.Run(c.name+" leaves the floor read back unconfirmed", func(t *testing.T) {
			logs := captureLog(t)
			s, port := started(t, c.err, c.stored)
			if !s.trustFloorUnconfirmed || !s.trustFloorStale {
				t.Fatalf("unconfirmed %t stale %t after a failed confirm", s.trustFloorUnconfirmed, s.trustFloorStale)
			}
			// The line configuration.md (ES, "state") tells the operator to
			// look for.
			want := fmt.Sprintf("es state: ES could not write its trust floor, sequence 3, again at start: %v; "+
				"it accepts EGS trust only above sequence 3 until it stores a higher one: check the disk under state.dir /srv/es-state, then restart ES\n", c.err)
			if logs.String() != want {
				t.Fatalf("the start logged %q, want %q", logs.String(), want)
			}
			for range 2 {
				err := s.holdTrustFloor(ctx, 3, lists("three"))
				if !errors.Is(err, errTrustFloorUnconfirmed) || !strings.Contains(err.Error(), "check that disk, then restart ES") {
					t.Fatalf("the floor's own sequence and lists after a failed confirm: %v", err)
				}
			}
			if port.reads != 1 || s.trustFloorRevision != c.revision {
				t.Fatalf("reads %d revision %d, want 1 and %d", port.reads, s.trustFloorRevision, c.revision)
			}
			if err := s.holdTrustFloor(ctx, 2, lists("two")); !errors.Is(err, errTrustOlderThanFloor) {
				t.Fatalf("a lower sequence: %v", err)
			}
			if err := s.holdTrustFloor(ctx, 4, lists("four")); err != nil || s.trustFloorUnconfirmed {
				t.Fatalf("a higher sequence: %v, unconfirmed %t", err, s.trustFloorUnconfirmed)
			}
			if len(port.raises) != 1 || port.raises[0].Revision != c.revision {
				t.Fatalf("raises %+v, want one at revision %d", port.raises, c.revision)
			}
			if err := s.holdTrustFloor(ctx, 4, lists("four")); err != nil {
				t.Fatalf("control: the stored floor's own sequence after the raise committed: %v", err)
			}
		})
	}
}

// A missing floor row means the installation database is damaged or was made
// by another program: the refusals at start name the missing floor and point
// to the restore rule, not to reading the floor again or restarting ES, and
// the decisions stay as they were.
func TestAMissingTrustFloorPointsToTheRestoreRule(t *testing.T) {
	ctx := context.Background()
	lists := func(name string) [32]byte { return sha256.Sum256([]byte(name)) }
	start := controlstate.Floor{Value: 3, Digest: lists("three"), DigestKnown: true, Revision: 5, Epoch: 1}
	checkLine := func(t *testing.T, text string) {
		t.Helper()
		for _, want := range []string{
			controlstate.ErrNoFloor.Error(),
			"no " + string(controlstate.FloorTrustSequence) + " floor",
			"state.dir /srv/es-state",
			"missing",
			"damaged or was made by another program",
			"restore rule",
			".docs/system_overview/configuration.md",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("the refusal %q does not name %q", text, want)
			}
		}
		for _, unwanted := range []string{"restart ES", "read ES's trust floor again"} {
			if strings.Contains(text, unwanted) {
				t.Fatalf("the refusal %q tells the operator %q", text, unwanted)
			}
		}
	}

	t.Run("confirm at start", func(t *testing.T) {
		logs := captureLog(t)
		port := &faultyTrustFloor{stored: start, confirmErr: controlstate.ErrNoFloor}
		s := &Service{trustFloor: port, trustFloorUnconfirmed: true}
		s.cfg.State.Dir = "/srv/es-state"
		s.setTrustFloor(start)
		s.confirmTrustFloor(ctx)
		line := logs.String()
		t.Logf("confirmTrustFloor with a missing floor: %s", line)
		checkLine(t, line)
		if !strings.Contains(line, "ES could not write its trust floor, sequence 3, again at start") {
			t.Fatalf("the confirm logged %q", line)
		}
		if strings.Contains(line, "accepts EGS trust") {
			t.Fatalf("the confirm logged %q, and ES accepts no trust without its floor", line)
		}
		if !s.trustFloorStale || !s.trustFloorUnconfirmed {
			t.Fatalf("stale %t unconfirmed %t after a missing floor at start", s.trustFloorStale, s.trustFloorUnconfirmed)
		}
		if len(port.confirms) != 1 || port.confirms[0] != 5 {
			t.Fatalf("the start confirmed at revisions %v, want [5]", port.confirms)
		}
	})

	t.Run("reread after a failed write", func(t *testing.T) {
		port := &faultyTrustFloor{stored: start, floorErr: controlstate.ErrNoFloor}
		s := &Service{trustFloor: port}
		s.cfg.State.Dir = "/srv/es-state"
		s.setTrustFloor(start)
		s.trustFloorStale = true
		err := s.holdTrustFloor(ctx, 3, lists("three"))
		t.Logf("holdTrustFloor with a missing floor on reread: %v", err)
		if err == nil || !errors.Is(err, errTrustFloorUnreadable) || errors.Is(err, errTrustOlderThanFloor) || errors.Is(err, errTrustFloorUnconfirmed) {
			t.Fatalf("holdTrustFloor with a missing floor on reread: %v, want only errTrustFloorUnreadable", err)
		}
		checkLine(t, err.Error())
		if !s.trustFloorStale || s.trustFloorUnconfirmed || len(port.raises) != 0 {
			t.Fatalf("stale %t unconfirmed %t raises %d after a missing floor on reread", s.trustFloorStale, s.trustFloorUnconfirmed, len(port.raises))
		}
	})

	t.Run("raise", func(t *testing.T) {
		port := &faultyTrustFloor{stored: start, raiseErr: controlstate.ErrNoFloor}
		s := &Service{trustFloor: port}
		s.cfg.State.Dir = "/srv/es-state"
		s.setTrustFloor(start)
		err := s.holdTrustFloor(ctx, 4, lists("four"))
		t.Logf("holdTrustFloor with a missing floor on raise: %v", err)
		if err == nil || !errors.Is(err, controlstate.ErrNoFloor) || errors.Is(err, controlstate.ErrCommitUnknown) ||
			errors.Is(err, errTrustOlderThanFloor) || errors.Is(err, errTrustFloorUnreadable) || errors.Is(err, errTrustFloorUnconfirmed) {
			t.Fatalf("holdTrustFloor with a missing floor on raise: %v, want only ErrNoFloor", err)
		}
		if !strings.Contains(err.Error(), "store trust sequence 4 as ES's trust floor") {
			t.Fatalf("holdTrustFloor with a missing floor on raise: %v, want the store prefix", err)
		}
		checkLine(t, err.Error())
		if !s.trustFloorStale || s.trustFloorUnconfirmed || len(port.raises) != 1 {
			t.Fatalf("stale %t unconfirmed %t raises %d after a missing floor on raise", s.trustFloorStale, s.trustFloorUnconfirmed, len(port.raises))
		}
	})
}

// ES does not start with an installation database that has no row for its trust
// floor, and says what to do.
func TestESDoesNotStartWithoutItsTrustFloorRow(t *testing.T) {
	dir := newTestStateDir(t)
	db, err := sql.Open("sqlite", filepath.Join(dir, controlstate.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var kept string
	if err := db.QueryRow(`SELECT sql FROM sqlite_schema WHERE name = 'es_floor_kept'`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TRIGGER es_floor_kept; DELETE FROM es_floor; ` + kept); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, _, err := openTrustFloor(esconfig.StateConfig{Dir: dir})
	if store != nil || !errors.Is(err, controlstate.ErrCorrupt) || !strings.Contains(err.Error(), "follow the restore rule (.docs/system_overview/configuration.md, \"state\")") {
		t.Fatalf("ES starts without its trust floor: %v", err)
	}
}

// When something replaced the database while ES started, no line tells the
// operator to restart ES at once: the file that ES has open can be lost then.
// Each line says that this ES ends by itself. An answer under the floor's own
// sequence is refused all the same. Once a later write has an unknown outcome, the
// refusal speaks of the disk again.
func TestADatabaseReplacedWhileESStartsIsSavedBeforeARestart(t *testing.T) {
	ctx := context.Background()
	lists := func(name string) [32]byte { return sha256.Sum256([]byte(name)) }
	dir := newTestStateDir(t)
	store, err := controlstate.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.RaiseFloor(ctx, controlstate.FloorTrustSequence, 1, 3, lists("three")); err != nil {
		t.Fatal(err)
	}
	floor, err := store.Floor(ctx, controlstate.FloorTrustSequence)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, controlstate.FileName), filepath.Join(t.TempDir(), "moved")); err != nil {
		t.Fatal(err)
	}
	s := &Service{trustFloor: store, trustFloorUnconfirmed: true}
	s.cfg.State.Dir = dir
	s.setTrustFloor(floor)
	logs := captureLog(t)
	s.confirmTrustFloor(ctx)
	line := logs.String()
	for _, want := range []string{"ES could not write its trust floor, sequence 3, again at start", "nothing is at " + filepath.Join(dir, controlstate.FileName) + " now", "before ES ends, save the file that it has open",
		"; because ES is starting, it does not wait for that: it ends once EGS has answered, unless it can store a higher trust sequence by then"} {
		if !strings.Contains(line, want) {
			t.Fatalf("the start logged %q without %q", line, want)
		}
	}
	for _, unwanted := range []string{"restart ES", "check the disk", "accepts EGS trust"} {
		if strings.Contains(line, unwanted) {
			t.Fatalf("the start logged %q with %q", line, unwanted)
		}
	}
	err = s.holdTrustFloor(ctx, 3, lists("three"))
	if !errors.Is(err, errTrustFloorUnconfirmed) || strings.Contains(err.Error(), "check that disk") ||
		!strings.Contains(err.Error(), " was replaced or removed; "+endsAtStart) {
		t.Fatalf("the floor's own sequence is answered with %v", err)
	}
	if err := s.holdTrustFloor(ctx, 4, lists("four")); !errors.Is(err, controlstate.ErrReplaced) {
		t.Fatalf("a higher sequence is answered with %v", err)
	}

	s.trustFloor = &faultyTrustFloor{stored: floor, raiseErr: controlstate.ErrCommitUnknown}
	if err := s.holdTrustFloor(ctx, 4, lists("four")); !errors.Is(err, controlstate.ErrCommitUnknown) {
		t.Fatalf("a raise of unknown outcome is answered with %v", err)
	}
	if err := s.holdTrustFloor(ctx, 3, lists("three")); !errors.Is(err, errTrustFloorUnconfirmed) || !strings.Contains(err.Error(), "check that disk, then restart ES") {
		t.Fatalf("after a raise of unknown outcome the floor's own sequence is answered with %v", err)
	}
}

// An ES that is starting when its database is gone can't wait until somebody has
// saved the file. So its last line says that it ends, what that means for the
// file, and what to do then, and never to save the file before a stop. Only a
// database that is back and takes a higher sequence lets that start go on.
func TestAnESThatLosesItsDatabaseWhileItStartsSaysThatItEnds(t *testing.T) {
	ctx := context.Background()
	for name, test := range map[string]struct {
		sequence int64
		back     bool
		starts   bool
	}{
		"gone, the floor's own sequence":          {6, false, false},
		"gone, a higher sequence":                 {7, false, false},
		"gone and back, the floor's own sequence": {6, true, false},
		"gone and back, a higher sequence":        {7, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newTestStateDir(t)
			before := newAdmissionTrustFixture(t)
			attachTrustFloor(t, before.service, dir)
			before.egs.serveAt(before.trust, 6)
			before.admitted()
			stopped(t, before.service)

			f := newAdmissionTrustFixture(t)
			startFresh(f.service)
			store, floor, err := openTrustFloor(esconfig.StateConfig{Dir: dir})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			s := f.service
			s.cfg.State.Dir = dir
			s.trustFloor, s.decisions, s.runs, s.trustFloorUnconfirmed = store, store, store, true
			s.setTrustFloor(floor)
			path, aside := filepath.Join(dir, controlstate.FileName), filepath.Join(t.TempDir(), "moved")
			if err := os.Rename(path, aside); err != nil {
				t.Fatal(err)
			}
			captureLog(t)
			s.confirmTrustFloor(ctx)
			if test.back {
				if err := os.Rename(aside, path); err != nil {
					t.Fatal(err)
				}
			}
			f.egs.serveAt(f.trust, test.sequence)
			err = s.Initialize(ctx)
			if test.starts {
				if err != nil {
					t.Fatalf("with the database back and a higher sequence, the start ends with %v", err)
				}
				return
			}
			if err == nil || !strings.HasSuffix(err.Error(), "; "+endsAtStart) || strings.Contains(err.Error(), "restart ES") {
				t.Fatalf("the start ends with %v", err)
			}
		})
	}
}

// RT3-1 and RT3-2 of red-team 03 of ES #160, through NewService. After a
// raise of unknown outcome, an ES started again in the same boot reads back
// the floor that the kernel holds, which the disk may not, and nothing
// outside the database says so: the ES that wrote it can die before it
// records anything, and a record kept outside the database can be lost.
// So every start writes the floor it reads again before it trusts it:
// whenever NewService returns a Service that trusts its floor, a copy of
// the database file alone holds that floor at the confirm's revision.
func TestARestartedESWritesItsFloorAgainBeforeItTrustsIt(t *testing.T) {
	ctx := context.Background()
	workspace := physicalTestTempDir(t)
	cfg := newExecutionRootStartupTestConfig(t, filepath.Join(workspace, "stage"), filepath.Join(workspace, "results"))
	cfg.Nomad = esconfig.NomadConfig{}
	cfg.Execution = esconfig.ExecutionConfig{}
	cfg.State.Dir = newTestStateDir(t)
	lists, err := trustListsDigest(egscontract.RuntimeTrustPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T, want controlstate.Floor) *Service {
		t.Helper()
		service, err := NewService(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = service.Close() })
		if got := storedFloor(t, cfg.State.Dir); got != want {
			t.Fatalf("after the start the database file alone holds %+v, want %+v", got, want)
		}
		if service.trustFloorUnconfirmed || service.trustFloorStale || service.trustFloorRevision != want.Revision || service.trustSequence != want.Value {
			t.Fatalf("the started Service holds floor %d at revision %d, unconfirmed %t, stale %t", service.trustSequence, service.trustFloorRevision, service.trustFloorUnconfirmed, service.trustFloorStale)
		}
		return service
	}

	first := start(t, controlstate.Floor{Value: 0, Revision: 2, Epoch: 1})
	if err := first.holdTrustFloor(ctx, 5, lists); err != nil {
		t.Fatalf("control: sequence 5: %v", err)
	}
	first.trustFloor = unknownAfterStore{first.trustFloor}
	if err := first.holdTrustFloor(ctx, 7, lists); !errors.Is(err, controlstate.ErrCommitUnknown) {
		t.Fatalf("a raise of unknown outcome: %v", err)
	}
	if err := first.holdTrustFloor(ctx, 7, lists); !errors.Is(err, errTrustFloorUnconfirmed) {
		t.Fatalf("the floor read back in the same process: %v", err)
	}
	stopped(t, first)

	// The process that wrote 7 left nothing outside the database; the next
	// start trusts 7 only once it has written it again.
	seven := controlstate.Floor{Value: 7, Digest: lists, DigestKnown: true, Revision: 5, Epoch: 1}
	second := start(t, seven)
	if err := second.holdTrustFloor(ctx, 7, lists); err != nil {
		t.Fatalf("the confirmed floor's own sequence and lists: %v", err)
	}
	if err := second.holdTrustFloor(ctx, 6, lists); !errors.Is(err, errTrustOlderThanFloor) {
		t.Fatalf("a lower sequence after the restart: %v", err)
	}
	stopped(t, second)
	seven.Revision++
	third := start(t, seven)
	stopped(t, third)
}

// unknownAfterStore is an installation database whose raises are stored
// but answer ErrCommitUnknown, as after a disk error at the sync of a write
// that reached the kernel: a later read, by this process or by a later one
// in the same boot, returns the raised floor, which the disk may not hold.
type unknownAfterStore struct{ controlstate.Store }

func (u unknownAfterStore) RaiseFloor(ctx context.Context, name controlstate.FloorName, expectedRevision, value int64, digest [32]byte) (controlstate.Floor, error) {
	if _, err := u.Store.RaiseFloor(ctx, name, expectedRevision, value, digest); err != nil {
		return controlstate.Floor{}, err
	}
	return controlstate.Floor{}, fmt.Errorf("%w: disk I/O error", controlstate.ErrCommitUnknown)
}

// acceptTrustModel uses no lists whose sequence the floor has not stored:
// when the write fails, the newest lists the Service accepted stay as they
// were.
func TestAcceptTrustModelKeepsTheHeldListsWhenTheFloorWriteFails(t *testing.T) {
	ctx := context.Background()
	old := egscontract.RuntimeTrustPolicy{SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"signer-a"}}}
	next := snapshotRuntimeTrustModel(old)
	next.ArtifactPolicy.RevokedArtifacts = []string{"sha256:" + strings.Repeat("ab", 32)}
	oldLists, err := trustListsDigest(old)
	if err != nil {
		t.Fatal(err)
	}
	port := &faultyTrustFloor{stored: controlstate.Floor{Value: 7, Digest: oldLists, DigestKnown: true, Revision: 1, Epoch: 1}, raiseErr: controlstate.ErrUnavailable}
	s := &Service{trustFloor: port}
	s.setTrustFloor(port.stored)
	accepted := snapshotRuntimeTrustModel(old)
	s.trustModel, s.trustModelSequence = &accepted, 7
	if err := s.acceptTrustModel(ctx, next, 8); err == nil {
		t.Fatal("lists under sequence 8 were accepted although the floor did not store it")
	}
	if s.trustModelSequence != 7 || len(s.trustModel.ArtifactPolicy.RevokedArtifacts) != 0 {
		t.Fatalf("the held lists moved to sequence %d", s.trustModelSequence)
	}
	if err := s.acceptTrustModel(ctx, next, 8); err != nil || s.trustModelSequence != 8 || len(s.trustModel.ArtifactPolicy.RevokedArtifacts) != 1 {
		t.Fatalf("control: the stored sequence 8 was not accepted: %v", err)
	}
}

// ES does not start without its installation database, and a new Service
// starts from the floor the database stores: without lists after init or a
// restore, so only a higher sequence passes.
func TestNewServiceStartsOnlyOverItsInstallationDatabase(t *testing.T) {
	workspace := physicalTestTempDir(t)
	cfg := newExecutionRootStartupTestConfig(t, filepath.Join(workspace, "stage"), filepath.Join(workspace, "results"))
	cfg.Nomad = esconfig.NomadConfig{}
	cfg.Execution = esconfig.ExecutionConfig{}
	refused := func(t *testing.T, dir, want string) {
		t.Helper()
		cfg := cfg
		cfg.State.Dir = dir
		if service, err := NewService(cfg); err == nil || service != nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("state.dir %q: %v, want a refusal with %q", dir, err, want)
		}
	}
	refused(t, "", "state.dir is not set: ES keeps its trust floor there; set it and run `es state init` once")
	empty := filepath.Join(workspace, "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	refused(t, empty, "has no installation database: on a new host run `es state init`")
	open := filepath.Join(workspace, "open")
	if err := os.Mkdir(open, 0o750); err != nil {
		t.Fatal(err)
	}
	refused(t, open, "open the installation database in state.dir "+open)

	dir := filepath.Join(workspace, "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlstate.Init(context.Background(), dir, 12); err != nil {
		t.Fatal(err)
	}
	cfg.State.Dir = dir
	service, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	if service.trustFloor == nil || service.trustSequence != 12 || service.trustListsKnown || service.trustFloorRevision != 2 || service.trustFloorUnconfirmed {
		t.Fatalf("the new Service holds floor %d, lists known %t, revision %d, unconfirmed %t", service.trustSequence, service.trustListsKnown, service.trustFloorRevision, service.trustFloorUnconfirmed)
	}
	lists, err := trustListsDigest(egscontract.RuntimeTrustPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := service.holdTrustFloor(ctx, 12, lists); err == nil || !strings.Contains(err.Error(), "names no lists") {
		t.Fatalf("the floor's own sequence after init: %v", err)
	}
	if err := service.holdTrustFloor(ctx, 13, lists); err != nil {
		t.Fatalf("a higher sequence after init: %v", err)
	}
	refused(t, dir, "open the installation database in state.dir "+dir)
	stopped(t, service)
	if err := service.holdTrustFloor(ctx, 13, lists); !errors.Is(err, errTrustFloorUnreadable) {
		t.Fatalf("the floor's own sequence and lists after Close: %v, want the unreadable-floor refusal", err)
	}
	again, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	if again.trustSequence != 13 || !again.trustListsKnown || again.trustLists != lists {
		t.Fatalf("a restarted Service holds floor %d, lists known %t", again.trustSequence, again.trustListsKnown)
	}
}

// A confirmation whose answer the trust floor cannot judge, because the
// floor cannot be read again after a failed write, confirms nothing, even
// the view's own trust; once the floor reads again, the same answer
// confirms.
func TestOperationalAdmissionConfirmationWithAnUnreadableFloorConfirmsNothing(t *testing.T) {
	ctx := context.Background()
	f := makeOperationalFixture(t, "")
	s, egs := operationalProofServiceWithEGS(t, f, operationalAllowingChange)
	view := operationalInstalledView(s)
	lists, err := trustListsDigest(view.Trust())
	if err != nil {
		t.Fatal(err)
	}
	port := &faultyTrustFloor{stored: controlstate.Floor{Value: view.Sequence(), Digest: lists, DigestKnown: true, Revision: 1, Epoch: 1},
		floorErr: controlstate.ErrUnavailable}
	s.mu.Lock()
	s.trustFloor = port
	s.setTrustFloor(port.stored)
	s.trustFloorStale = true
	s.mu.Unlock()
	egs.serveAt(view.Trust(), view.Sequence())
	s.confirmOperationalAdmission(ctx)
	if status := s.operational.Inspect(s); status.Superseded || !status.Confirmed.IsZero() {
		t.Fatalf("an unreadable floor: superseded=%t confirmed %v", status.Superseded, status.Confirmed)
	}
	port.floorErr = nil
	s.confirmOperationalAdmission(ctx)
	if _, current := s.currentOperationalAdmission(f.domain.realm); !current || s.operational.Inspect(s).Confirmed.IsZero() {
		t.Fatal("control: the view's own trust did not confirm once the floor read again")
	}
}

// RT2-5: a confirmation whose answer is under the view's own sequence,
// while the floor at that sequence is one ES only read back after a write
// whose outcome is unknown, confirms nothing and supersedes nothing. An
// answer under a higher sequence, at which the floor was read back, still
// latches supersession, as any newer trust does.
func TestOperationalAdmissionConfirmationUnderAnUnconfirmedFloorConfirmsNothing(t *testing.T) {
	ctx := context.Background()
	for _, ahead := range []bool{false, true} {
		f := makeOperationalFixture(t, "")
		s, egs := operationalProofServiceWithEGS(t, f, operationalAllowingChange)
		view := operationalInstalledView(s)
		lists, err := trustListsDigest(view.Trust())
		if err != nil {
			t.Fatal(err)
		}
		floor := controlstate.Floor{Value: view.Sequence(), Digest: lists, DigestKnown: true, Revision: 1, Epoch: 1}
		if ahead {
			floor.Value++
		}
		port := &faultyTrustFloor{stored: floor}
		s.mu.Lock()
		s.trustFloor = port
		s.setTrustFloor(floor)
		s.trustFloorStale, s.trustFloorUnconfirmed = true, true
		s.mu.Unlock()
		egs.serveAt(view.Trust(), floor.Value)
		s.confirmOperationalAdmission(ctx)
		status := s.operational.Inspect(s)
		if !ahead {
			if status.Superseded || !status.Confirmed.IsZero() || port.reads != 1 || len(port.raises) != 0 {
				t.Fatalf("an unconfirmed floor at the view's sequence: superseded=%t confirmed %v reads %d raises %d",
					status.Superseded, status.Confirmed, port.reads, len(port.raises))
			}
			s.mu.Lock()
			s.trustFloorUnconfirmed = false
			s.mu.Unlock()
			s.confirmOperationalAdmission(ctx)
			if _, current := s.currentOperationalAdmission(f.domain.realm); !current || s.operational.Inspect(s).Confirmed.IsZero() {
				t.Fatal("control: the view's own trust did not confirm under a confirmed floor")
			}
			continue
		}
		if !status.Superseded {
			t.Fatal("an unconfirmed floor above the view's sequence: newer trust did not supersede the view")
		}
	}
}

// After es state restore -trust-floor n over a backup whose floor named
// lists, an EGS that serves those lists under exactly n is refused: the
// restored floor names no lists, so an EGS put back with the backup's
// egs.json and update_revision n starts nothing, and only a higher sequence
// does (.docs/system_overview/configuration.md, ES, "state").
func TestARestoredESRefusesTheBackupsListsUnderTheRestoredFloor(t *testing.T) {
	ctx := context.Background()
	dir := newTestStateDir(t)
	f := newAdmissionTrustFixture(t)
	attachTrustFloor(t, f.service, dir)
	f.egs.serveAt(f.trust, 6)
	if err := f.prepare(); err != nil {
		t.Fatalf("control: an admission under sequence 6: %+v", err)
	}
	stopped(t, f.service)
	before, after, _, err := controlstate.Restore(ctx, dir, 9)
	if err != nil {
		t.Fatal(err)
	}
	if before.Value != 6 || !before.DigestKnown || after.Value != 9 || after.DigestKnown {
		t.Fatalf("the restore went from %+v to %+v, want 6 with lists to 9 with none", before, after)
	}

	restored := newAdmissionTrustFixture(t)
	startFresh(restored.service)
	attachTrustFloor(t, restored.service, dir)
	restored.egs.serveAt(f.trust, 9)
	want := "EGS served trust sequence 9, the sequence of ES's trust floor, which names no lists since the floor was set by hand"
	if err := restored.service.Initialize(ctx); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("a restored ES under the backup's lists at sequence 9: %v, want %q", err, want)
	}
	if restored.service.trustModelVerified || restored.service.trustModel != nil {
		t.Fatal("a refused startup left trust verified")
	}
	restored.egs.serveAt(f.trust, 10)
	if err := restored.service.Initialize(ctx); err != nil {
		t.Fatalf("control: a restored ES under a higher sequence: %v", err)
	}
	if sequence, lists := restored.held(); sequence != 10 || lists != canonicalTrust(t, f.trust) {
		t.Fatalf("a restored ES under sequence 10 holds sequence %d", sequence)
	}
}

// copyDatabaseFileAlone copies dir's es-state.sqlite3, and nothing beside
// it, into a new state folder, as a backup or a move of that one file
// would, and returns the new folder.
func copyDatabaseFileAlone(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, controlstate.FileName))
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(to, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(to, controlstate.FileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return to
}

// storedFloor reads the trust floor in a copy of dir's database file alone,
// which holds only what was committed.
func storedFloor(t *testing.T, dir string) controlstate.Floor {
	t.Helper()
	ctx := context.Background()
	store, err := controlstate.Open(ctx, copyDatabaseFileAlone(t, dir))
	if err != nil {
		t.Fatalf("open a copy of the database file alone: %v", err)
	}
	defer store.Close()
	floor, err := store.Floor(ctx, controlstate.FloorTrustSequence)
	if err != nil {
		t.Fatal(err)
	}
	return floor
}

// RT160-1 of red-team 01 of ES #160, end to end. ES refuses an artifact
// that EGS revoked under sequence 6, and stores floor 6. A new ES on a copy
// of the database file alone, taken while the first ES still runs, holds
// floor 6 too: it refuses EGS's older trust under sequence 5, and with it
// the revoked artifact.
func TestARevokedArtifactStaysRefusedOnACopyOfTheDatabaseFileAlone(t *testing.T) {
	ctx := context.Background()
	dir := newTestStateDir(t)
	f := newAdmissionTrustFixture(t)
	startFresh(f.service)
	attachTrustFloor(t, f.service, dir)
	f.egs.serveAt(f.trust, 5)
	if err := f.service.Initialize(ctx); err != nil {
		t.Fatalf("start under sequence 5: %v", err)
	}
	f.admitted()
	f.egs.serveAt(f.revokingArtifact(), 6)
	if err := f.prepare(); err == nil || err.Code != "artifact_revoked" {
		t.Fatalf("under sequence 6 the revoked artifact: %+v", err)
	}

	alone := copyDatabaseFileAlone(t, dir)
	startFresh(f.service)
	f.service.trustFloor = nil
	attachTrustFloor(t, f.service, alone)
	if f.service.trustSequence != 6 {
		t.Fatalf("an ES on the database file alone reads floor %d, want 6", f.service.trustSequence)
	}
	f.egs.serveAt(f.trust, 5)
	if err := f.service.Initialize(ctx); err == nil || !strings.Contains(err.Error(), "older than sequence 6") {
		t.Fatalf("an ES on the database file alone under EGS's older sequence 5: %v", err)
	}
	if err := f.prepare(); err == nil {
		t.Fatal("an ES on the database file alone admitted the revoked artifact under EGS's older trust")
	}
}

// RT160-2, through Service.Prepare. Each time EGS publishes a higher
// sequence, one caller leaves at a random moment while ES stores it, beside
// a caller that stays. ES never holds a floor it did not store: whenever
// its floor is not marked stale, its sequence is the one committed in the
// installation database.
func TestACallerThatLeavesDuringTheFloorWriteNeverLeavesESAboveTheStoredFloor(t *testing.T) {
	ctx := context.Background()
	dir := newTestStateDir(t)
	f := newAdmissionTrustFixture(t)
	startFresh(f.service)
	attachTrustFloor(t, f.service, dir)
	request := f.artifact.prepareRequest()
	f.egs.serveAt(f.trust, 5)
	if err := f.service.Initialize(ctx); err != nil {
		t.Fatalf("start under sequence 5: %v", err)
	}
	f.admitted()

	rng := rand.New(rand.NewSource(1612))
	left := map[string]int{}
	for sequence := int64(6); sequence < 6+2*300; sequence += 2 {
		f.egs.serveAt(f.revokingArtifact(), sequence)
		leaving, leave := context.WithCancel(testCallerContext())
		timer := time.AfterFunc(time.Duration(rng.Intn(2500))*time.Microsecond, leave)
		var wg sync.WaitGroup
		var first, second *Error
		wg.Add(2)
		go func() { defer wg.Done(); _, first = f.service.Prepare(leaving, request) }()
		go func() { defer wg.Done(); _, second = f.service.Prepare(testCallerContext(), request) }()
		wg.Wait()
		timer.Stop()
		leave()
		if first != nil {
			left[first.Code]++
		}
		f.service.mu.RLock()
		held, stale := f.service.trustSequence, f.service.trustFloorStale
		f.service.mu.RUnlock()
		if stored := storedFloor(t, dir); !stale && held != stored.Value {
			t.Fatalf("EGS sequence %d: ES holds floor %d, not marked stale, while the database holds %d (the caller that left got %+v, the other %+v)",
				sequence, held, stored.Value, first, second)
		}
		// The next round starts from a stored sequence that admits.
		f.egs.serveAt(f.trust, sequence+1)
		for try := 0; ; try++ {
			if err := f.prepare(); err == nil {
				break
			} else if try > 5 {
				t.Fatalf("sequence %d is not admitted: %+v", sequence+1, err)
			}
		}
	}
	t.Logf("what the callers that left got: %v", left)
}
