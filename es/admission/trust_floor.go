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

// trustFloorRefusal is a refusal of the trust floor: its text is the one
// line ES logs, and kind, when set, is what errors.Is matches.
type trustFloorRefusal struct {
	kind error
	text string
}

func (r trustFloorRefusal) Error() string { return r.text }

func (r trustFloorRefusal) Is(target error) bool { return r.kind != nil && target == r.kind }

// openTrustFloor opens the installation database that state.dir names,
// reads its trust floor, and opens the installation's runtime record in
// state.runtime_dir. ES does not start without either: a database that ES
// made again by itself after a loss would start at the lowest floor and
// accept trust it had already left behind, and without the record a
// restart in the same boot would forget a write of unknown outcome and
// accept trust under a floor the disk may not hold
// (.docs/system_overview/contracts.md, section 8, "Trust floor").
func openTrustFloor(cfg esconfig.StateConfig) (controlstate.Store, *controlstate.RuntimeRecord, controlstate.Floor, error) {
	if cfg.Dir == "" {
		return nil, nil, controlstate.Floor{}, errors.New("state.dir is not set: ES keeps its trust floor there; set it and run `es state init` once (.docs/system_overview/configuration.md, \"state\")")
	}
	if cfg.RuntimeDir == "" {
		return nil, nil, controlstate.Floor{}, errors.New("state.runtime_dir is not set: ES records there a write of its trust floor whose outcome is unknown; set it to a folder of ES's user that only a reboot clears (.docs/system_overview/configuration.md, \"state\")")
	}
	ctx := context.Background()
	store, err := controlstate.Open(ctx, cfg.Dir)
	if errors.Is(err, controlstate.ErrNotFound) {
		return nil, nil, controlstate.Floor{}, fmt.Errorf("state.dir %s has no installation database: on a new host run `es state init`; after a loss or a restore follow the restore rule (.docs/system_overview/configuration.md, \"state\")", cfg.Dir)
	}
	if err != nil {
		return nil, nil, controlstate.Floor{}, fmt.Errorf("open the installation database in state.dir %s: %w", cfg.Dir, err)
	}
	installation, err := store.Installation(ctx)
	if err == nil {
		var floor controlstate.Floor
		if floor, err = store.Floor(ctx, controlstate.FloorTrustSequence); err == nil {
			record, recordErr := controlstate.OpenRuntimeRecord(cfg.RuntimeDir, installation)
			if recordErr != nil {
				_ = store.Close()
				return nil, nil, controlstate.Floor{}, fmt.Errorf("open ES's runtime record in state.runtime_dir %s: %w; give ES's user a folder there that only a reboot clears (.docs/system_overview/configuration.md, \"state\")", cfg.RuntimeDir, recordErr)
			}
			log.Printf("es state: installation %x, epoch %d, trust floor sequence %d", installation.ID[:8], installation.Epoch, floor.Value)
			if record.Unconfirmed() {
				log.Printf("es state: the trust floor, sequence %d, is not confirmed on disk: %s records that, since the host started, %s; ES accepts EGS trust only above sequence %d until it stores a higher one", floor.Value, record.Path(), record.Recorded(), floor.Value)
			}
			return store, record, floor, nil
		}
	}
	_ = store.Close()
	return nil, nil, controlstate.Floor{}, fmt.Errorf("read the installation database in state.dir %s: %w", cfg.Dir, err)
}

// setTrustFloor makes floor the Service's copy of the stored trust floor.
// It leaves trustFloorUnconfirmed and the runtime record as they are: only
// a raise that commits clears them.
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
// own sequence is accepted, and only a higher sequence, once stored, is. The
// runtime record in state.runtime_dir carries that over a restart of ES
// until the host reboots. The caller holds Service.mu.
func (s *Service) holdTrustFloor(ctx context.Context, sequence int64, lists [32]byte) error {
	if s.trustFloorStale {
		floor, err := s.trustFloor.Floor(ctx, controlstate.FloorTrustSequence)
		if err != nil {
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
		return trustFloorRefusal{errTrustFloorUnconfirmed, fmt.Sprintf("ES's trust floor, sequence %d, is not confirmed on disk since a write to the installation database in state.dir %s ended with an unknown outcome; "+
			"check that disk, then set EGS's update_revision above %d and restart EGS", sequence, s.cfg.State.Dir, sequence)}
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
				if s.trustFloorRecord != nil {
					if markErr := s.trustFloorRecord.Mark(controlstate.FloorTrustSequence, sequence, err); markErr != nil {
						log.Printf("ES could not record in %s that its trust floor is not confirmed on disk (%v): until EGS's update_revision is set above %d and ES has stored it, restart ES only after a reboot of the host", s.trustFloorRecord.Path(), markErr, sequence)
					}
				}
				return fmt.Errorf("store trust sequence %d as ES's trust floor: %w; the disk under state.dir %s may not have stored it: "+
					"check that disk, then set EGS's update_revision above %d and restart EGS", sequence, err, s.cfg.State.Dir, sequence)
			}
			return fmt.Errorf("store trust sequence %d as ES's trust floor: %w", sequence, err)
		}
		s.setTrustFloor(floor)
		s.trustFloorUnconfirmed = false
		if s.trustFloorRecord != nil {
			if clearErr := s.trustFloorRecord.Clear(); clearErr != nil {
				log.Printf("ES could not clear %s after storing trust floor sequence %d (%v): an ES started again before a reboot accepts no EGS trust under sequence %d until it stores a higher one", s.trustFloorRecord.Path(), sequence, clearErr, sequence)
			}
		}
		return nil
	}
	s.trustSequence = sequence
	s.trustLists = lists
	s.trustListsKnown = true
	return nil
}
