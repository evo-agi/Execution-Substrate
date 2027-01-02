package admission

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"

	egscontract "execution-substrate/egs/contract"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

var (
	// errTrustOlderThanFloor marks a verified trust answer under a sequence
	// lower than the trust floor.
	errTrustOlderThanFloor = errors.New("trust older than the floor")
	// errTrustFloorUnreadable marks an answer that could not be judged,
	// because the stored floor could not be read again after a failed raise.
	errTrustFloorUnreadable = errors.New("the trust floor could not be read")
	// errTrustFloorUnconfirmed marks an answer under the floor's own sequence
	// while the floor is one ES only read back after a write whose outcome is
	// unknown: the disk may not hold it.
	errTrustFloorUnconfirmed = errors.New("the trust floor is not confirmed on disk")
)

// endsAtStart is what ES tells the operator when its installation database was
// replaced or removed while it started. ES doesn't start then, and the files that
// it had open end with it: nobody has the time to save one that was removed.
const endsAtStart = "ES ends, because it was starting: put the file that it opened back there before you start ES again; " +
	"when it was removed it is lost, so put a copy there and follow the restore rule (.docs/system_overview/configuration.md, \"state\")"

// trustFloorRefusal is a refusal of the trust floor: its text is the one
// line ES logs, and kind, when set, is what errors.Is matches.
type trustFloorRefusal struct {
	kind error
	text string
}

func (r trustFloorRefusal) Error() string { return r.text }

func (r trustFloorRefusal) Is(target error) bool { return r.kind != nil && target == r.kind }

// openTrustFloor opens the installation database that state.dir names and
// reads its trust floor. ES does not start without it: a database that ES
// made again by itself after a loss would start at the lowest floor and
// accept trust it had already left behind
// (.docs/system_overview/contracts.md, section 8, "Trust floor").
func openTrustFloor(cfg esconfig.StateConfig) (controlstate.Database, controlstate.Floor, error) {
	if cfg.Dir == "" {
		return nil, controlstate.Floor{}, errors.New("state.dir is not set: ES keeps its trust floor there; set it and run `es state init` once (.docs/system_overview/configuration.md, \"state\")")
	}
	ctx := context.Background()
	store, err := controlstate.Open(ctx, cfg.Dir)
	if errors.Is(err, controlstate.ErrNotFound) {
		return nil, controlstate.Floor{}, fmt.Errorf("state.dir %s has no installation database: on a new host run `es state init`; after a loss or a restore follow the restore rule (.docs/system_overview/configuration.md, \"state\")", cfg.Dir)
	}
	if err != nil {
		return nil, controlstate.Floor{}, fmt.Errorf("open the installation database in state.dir %s: %w", cfg.Dir, err)
	}
	installation, err := store.Installation(ctx)
	if err == nil {
		var floor controlstate.Floor
		if floor, err = store.Floor(ctx, controlstate.FloorTrustSequence); err == nil {
			log.Printf("es state: installation %x, epoch %d, trust floor sequence %d", installation.ID[:8], installation.Epoch, floor.Value)
			return store, floor, nil
		}
	}
	_ = store.Close()
	return nil, controlstate.Floor{}, fmt.Errorf("read the installation database in state.dir %s: %w", cfg.Dir, err)
}

// confirmTrustFloor writes the stored trust floor again, and syncs it,
// before the Service trusts it (.docs/system_overview/contracts.md, section
// 8, "Trust floor"). The floor that openTrustFloor read is only what this
// process can see: after a write of unknown outcome by an earlier ES, or a
// crash right after one, the kernel can hold a floor that the disk does
// not, and nothing outside the database records that. A confirm that
// commits puts on the disk what this process read. Until one commits, the
// floor stays unconfirmed: no answer under its own sequence is accepted,
// and only a higher sequence, once stored, is. NewService calls it once,
// before the Service is shared.
func (s *Service) confirmTrustFloor(ctx context.Context) {
	floor, err := s.trustFloor.ConfirmFloor(ctx, controlstate.FloorTrustSequence, s.trustFloorRevision)
	if err != nil {
		s.trustFloorStale = true
		s.trustFloorUnconfirmed = true
		// To restart ES is no step for either of these: a missing floor stays
		// missing, and a file that was replaced is lost when ES ends.
		if errors.Is(err, controlstate.ErrNoFloor) {
			log.Printf("es state: ES could not write its trust floor, sequence %d, again at start: %v; %s",
				s.trustSequence, err, missingTrustFloorAdvice(s.cfg.State.Dir))
			return
		}
		if errors.Is(err, controlstate.ErrReplaced) {
			s.trustFloorReplaced = true
			log.Printf("es state: ES could not write its trust floor, sequence %d, again at start: %v; "+
				"because ES is starting, it does not wait for that: it ends once EGS has answered, unless it can store a higher trust sequence by then", s.trustSequence, err)
			return
		}
		log.Printf("es state: ES could not write its trust floor, sequence %d, again at start: %v; it accepts EGS trust only above sequence %d until it stores a higher one: check the disk under state.dir %s, then restart ES", s.trustSequence, err, s.trustSequence, s.cfg.State.Dir)
		return
	}
	s.setTrustFloor(floor)
	s.trustFloorUnconfirmed = false
}

// missingTrustFloorAdvice is what ES tells the operator when the installation
// database has no row for its trust floor: the database is damaged or was
// made by another program, so the operator follows the restore rule.
func missingTrustFloorAdvice(dir string) string {
	return fmt.Sprintf("the installation database in state.dir %s has no %s floor: it is missing, "+
		"so the database is damaged or was made by another program; follow the restore rule "+
		"(.docs/system_overview/configuration.md, \"state\")", dir, controlstate.FloorTrustSequence)
}

// setTrustFloor makes floor the Service's copy of the stored trust floor.
// It leaves trustFloorUnconfirmed as it is: only a confirm at start or a
// raise that commits clears it.
func (s *Service) setTrustFloor(floor controlstate.Floor) {
	s.trustSequence = floor.Value
	s.trustLists = floor.Digest
	s.trustListsKnown = floor.DigestKnown
	s.trustFloorRevision = floor.Revision
	s.trustFloorStale = false
}

// trustListsDigest is the SHA-256 of the canonical bytes of trust lists, as
// the trust floor stores them.
func trustListsDigest(trust egscontract.RuntimeTrustPolicy) ([32]byte, error) {
	canonical, err := trust.CanonicalBytes()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

// holdTrustFloorOf is holdTrustFloor for an answer's lists.
func (s *Service) holdTrustFloorOf(ctx context.Context, served egscontract.RuntimeTrustPolicy, sequence int64) error {
	lists, err := trustListsDigest(served)
	if err != nil {
		return fmt.Errorf("EGS served trust lists ES cannot encode: %w", err)
	}
	return s.holdTrustFloor(ctx, sequence, lists)
}

// holdTrustFloor is the one rule of the trust floor, for every trust read
// of this Service. An answer under a sequence lower than the floor is
// refused. An answer under the floor's sequence is accepted only with the
// lists the floor names; a floor that names none, after a restore, accepts
// no answer under its own sequence. An answer under a higher sequence is
// accepted only once the installation database has stored it, with its
// lists, as the new floor. When that write fails, or its outcome is unknown,
// the answer is refused and the stored floor is read again before the next
// answer is judged. After an unknown outcome the floor read again is only
// what this process can see, which a disk error can leave apart from what
// the disk holds: until a later raise commits, no answer under that floor's
// own sequence is accepted, and only a higher sequence, once stored, is. A
// floor read at start is in the same state until confirmTrustFloor commits.
// The caller holds Service.mu.
func (s *Service) holdTrustFloor(ctx context.Context, sequence int64, lists [32]byte) error {
	if s.trustFloorStale {
		floor, err := s.trustFloor.Floor(ctx, controlstate.FloorTrustSequence)
		if err != nil {
			if errors.Is(err, controlstate.ErrNoFloor) {
				return trustFloorRefusal{errTrustFloorUnreadable, fmt.Sprintf("%s: %v", missingTrustFloorAdvice(s.cfg.State.Dir), err)}
			}
			return trustFloorRefusal{errTrustFloorUnreadable, fmt.Sprintf("read ES's trust floor again after a failed write: %v; if this line repeats, restart ES", err)}
		}
		s.setTrustFloor(floor)
	}
	switch {
	case sequence < s.trustSequence:
		// A request whose answer EGS signed just before an update can reach
		// this line after another request adopted the update: once is that
		// race, and the request can be sent again. A repeat is EGS itself.
		return trustFloorRefusal{errTrustOlderThanFloor, fmt.Sprintf("EGS served trust sequence %d, older than sequence %d, ES's trust floor; "+
			"if this line repeats, EGS runs an older egs.json: put its newest lists back, set update_revision above %d and restart EGS", sequence, s.trustSequence, s.trustSequence)}
	case sequence == s.trustSequence && s.trustFloorUnconfirmed:
		if s.trustFloorReplaced {
			return trustFloorRefusal{errTrustFloorUnconfirmed, fmt.Sprintf("ES's trust floor, sequence %d, is not confirmed on disk, because the installation database in state.dir %s was replaced or removed; %s",
				sequence, s.cfg.State.Dir, endsAtStart)}
		}
		return trustFloorRefusal{errTrustFloorUnconfirmed, fmt.Sprintf("ES's trust floor, sequence %d, is not confirmed on disk since a write to the installation database in state.dir %s failed or ended with an unknown outcome; "+
			"check that disk, then restart ES", sequence, s.cfg.State.Dir)}
	case sequence == s.trustSequence && !s.trustListsKnown:
		return fmt.Errorf("EGS served trust sequence %d, the sequence of ES's trust floor, which names no lists since the floor was set by hand: "+
			"set EGS's update_revision above %d and restart EGS", sequence, sequence)
	case sequence == s.trustSequence:
		if lists != s.trustLists {
			return fmt.Errorf("EGS serves other trust lists under sequence %d, the sequence of ES's trust floor, which ES accepted with other lists: "+
				"raise EGS's update_revision and restart EGS", sequence)
		}
		return nil
	}
	if s.trustFloor != nil {
		floor, err := s.trustFloor.RaiseFloor(ctx, controlstate.FloorTrustSequence, s.trustFloorRevision, sequence, lists)
		if err != nil {
			s.trustFloorStale = true
			if errors.Is(err, controlstate.ErrCommitUnknown) {
				s.trustFloorUnconfirmed = true
				s.trustFloorReplaced = false
				return fmt.Errorf("store trust sequence %d as ES's trust floor: %w; the disk under state.dir %s may not have stored it: "+
					"check that disk, then restart ES", sequence, err, s.cfg.State.Dir)
			}
			if errors.Is(err, controlstate.ErrNoFloor) {
				return fmt.Errorf("store trust sequence %d as ES's trust floor: %w; %s", sequence, err, missingTrustFloorAdvice(s.cfg.State.Dir))
			}
			return fmt.Errorf("store trust sequence %d as ES's trust floor: %w", sequence, err)
		}
		s.setTrustFloor(floor)
		s.trustFloorUnconfirmed = false
		return nil
	}
	s.trustSequence = sequence
	s.trustLists = lists
	s.trustListsKnown = true
	return nil
}
