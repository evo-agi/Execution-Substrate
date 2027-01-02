package controlstate

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"time"
)

// The record of ES's admission decisions (.docs/execution_lifecycle/contracts.md,
// section 5C) lives in the installation database, one row for each entry. An
// entry is one JSON object, stored and hashed as the exact bytes written. Each
// entry names the SHA-256 of the entry before it, so no entry can be changed,
// put in between two others or taken out from between them without changing
// every later one.

const (
	// DecisionSchemaName and DecisionSchemaVersion are the schema of the
	// entries ES writes. A record can also hold older ones, of version
	// earlierDecisionSchemaVersion, from before the owner policy.
	DecisionSchemaName           = "execution-substrate.admission-decision"
	DecisionSchemaVersion        = "v2"
	earlierDecisionSchemaVersion = "v1"
	// MaxDecisions is how many entries the record holds. ES deletes none by
	// itself: at the limit AppendDecision refuses with ErrRecordFull until the
	// owner trims the record. Only the entry that follows a run's admit is stored
	// past this limit and the next.
	MaxDecisions = 1_000_000
	// MaxDecisionsPerCaller is how many of them are of one caller, so that no
	// caller can fill the record alone: at the limit AppendDecision refuses that
	// caller's decisions with ErrCallerRoomUsed until a trim removes some.
	MaxDecisionsPerCaller = MaxDecisions / 10
	// MaxDecisionBytes is the longest entry the record takes.
	MaxDecisionBytes = 64 << 10

	decisionTimeFormat = "2006-01-02T15:04:05.000Z"
	digestLabel        = "sha256:"
)

var (
	// ErrRecordFull: the record holds MaxDecisions entries.
	ErrRecordFull = errors.New("the record of admission decisions is full")
	// ErrCallerRoomUsed: the record holds MaxDecisionsPerCaller entries of the
	// decision's caller.
	ErrCallerRoomUsed = errors.New("the caller has no room left in the record of admission decisions")
	// ErrDecisionTooLong: the entry would be longer than MaxDecisionBytes.
	ErrDecisionTooLong = errors.New("the entry is too long for the record of admission decisions")
	// ErrNotInRecord: the record has no entry with the sequence and hash that
	// a trim names.
	ErrNotInRecord = errors.New("the record has no such entry")
)

// What a decision is about, and what ES decided.
const (
	DecisionPrepare = "prepare"
	DecisionSubmit  = "submit"

	DecisionAdmit  = "admit"
	DecisionRefuse = "refuse"
	// DecisionUnknown follows an admit when Nomad did not confirm the job.
	DecisionUnknown = "unknown"
)

// Decision is one admission decision, without what the record adds to it: its
// schema, its place in the chain, the installation, the time and the salt.
type Decision struct {
	Operation string `json:"operation"`
	Outcome   string `json:"outcome"`
	// Stage and Answer say where ES stopped and what it answered. An admit has
	// neither.
	Stage          string            `json:"stage,omitempty"`
	Answer         *DecisionAnswer   `json:"answer,omitempty"`
	Run            *DecisionRun      `json:"run,omitempty"`
	Caller         string            `json:"caller,omitempty"`
	Request        DecisionRequest   `json:"request"`
	Artifact       *DecisionArtifact `json:"artifact,omitempty"`
	Mounts         []DecisionMount   `json:"mounts,omitempty"`
	RuntimeProfile string            `json:"runtime_profile,omitempty"`
	Limits         *DecisionLimits   `json:"limits,omitempty"`
	// EgressLane is empty for a run that gets no network.
	EgressLane string           `json:"egress_lane,omitempty"`
	Policy     *DecisionPolicy  `json:"policy,omitempty"`
	Trust      *DecisionTrust   `json:"trust,omitempty"`
	Config     *DecisionConfig  `json:"config,omitempty"`
	Release    *DecisionRelease `json:"release,omitempty"`
}

// DecisionAnswer is the refusal ES answered with.
type DecisionAnswer struct {
	Status  int    `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// DecisionRun is the run a :submit was admitted as.
type DecisionRun struct {
	ID string `json:"id"`
}

// DecisionRequest names the request by the digest of its body's exact bytes,
// when ES read the whole body, and by its trace ID.
type DecisionRequest struct {
	Digest  string `json:"digest,omitempty"`
	TraceID string `json:"trace_id,omitempty"`
}

// DecisionArtifact is an artifact ES judged. Digest is the one the request
// names; EvidenceDigest is set once ES has read the evidence, and the rest
// only once it has verified the evidence's signature.
type DecisionArtifact struct {
	Digest         string `json:"digest"`
	EvidenceDigest string `json:"evidence_digest,omitempty"`
	Type           string `json:"type,omitempty"`
	Publisher      string `json:"publisher,omitempty"`
	SignerKeyID    string `json:"signer_key_id,omitempty"`
	NetworkAccess  bool   `json:"network_access,omitempty"`
}

// DecisionMount is one mount of the request: its artifact, as far as ES judged
// it, and where the run would find it.
type DecisionMount struct {
	DecisionArtifact
	TargetPath string `json:"target_path"`
}

// DecisionLimits are the limits the run gets, also where the request leaves
// them out. TimeoutSeconds is 0, and then not in the entry, for a run without a
// time limit.
type DecisionLimits struct {
	CPUMHz         int `json:"cpu_mhz"`
	MemoryMB       int `json:"memory_mb"`
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// DecisionPolicy names the revision of the owner's policy that ES asked, and
// what it permitted, in the order ES asked.
type DecisionPolicy struct {
	Revision int64            `json:"revision"`
	Digest   string           `json:"digest"`
	Permits  []DecisionPermit `json:"permits,omitempty"`
}

// DecisionPermit is one effect of the run that the owner's rules permitted.
type DecisionPermit struct {
	Effect string `json:"effect"`
	// Mount is the digest of the mounted artifact, for a mount.
	Mount string `json:"mount,omitempty"`
	// Rules are the ids of the rules that permitted it, in order, up to
	// MaxDecisionRules, and MoreRules is how many more there were.
	Rules     []string `json:"rules"`
	MoreRules int      `json:"more_rules,omitempty"`
}

// MaxDecisionRules is the most rule ids that an entry names for one effect. A
// policy whose rules overlap could otherwise fill an entry past
// MaxDecisionBytes, and what the record cannot hold ES does not admit.
const MaxDecisionRules = 4

// DecisionTrust names the EGS trust model ES judged under.
type DecisionTrust struct {
	Sequence    int64  `json:"sequence"`
	ListsDigest string `json:"lists_digest"`
}

// DecisionConfig names the es.json ES runs with.
type DecisionConfig struct {
	Digest string `json:"digest"`
}

// DecisionRelease names the ES build.
type DecisionRelease struct {
	Revision   string `json:"revision"`
	Executable string `json:"executable"`
}

// decisionEntry is an entry as stored. Its first four fields come first in
// every entry, in this order, so that they can be checked byte by byte.
type decisionEntry struct {
	Schema       decisionSchemaID     `json:"schema"`
	Sequence     int64                `json:"sequence"`
	Previous     string               `json:"previous"`
	Installation decisionInstallation `json:"installation"`
	Time         string               `json:"time"`
	// Salt is 128 random bits. An entry's hash goes into ES's log and may go
	// further: without the salt nobody can test a guess at the entry against it.
	Salt string `json:"salt"`
	Decision
}

type decisionSchemaID struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type decisionInstallation struct {
	ID    string `json:"id"`
	Epoch int64  `json:"epoch"`
}

// StoredDecision is one entry of the record.
type StoredDecision struct {
	Sequence int64
	// Hash is the SHA-256 of Entry, which the next entry names as its
	// previous one.
	Hash  [32]byte
	Entry []byte
}

// DecisionRange is the first and the last entry the record holds. Both are
// zero when it holds none.
type DecisionRange struct {
	First, Last int64
}

// Count is how many entries the range holds.
func (r DecisionRange) Count() int64 {
	if r.Last == 0 {
		return 0
	}
	return r.Last - r.First + 1
}

// DecisionRoom is how many more entries the record takes: of all callers
// together, and of the caller of the entry it was returned with. It is below
// zero by the entries stored past a limit.
type DecisionRoom struct {
	Record, Caller int64
}

// DecisionRecord is the port to the record of ES's admission decisions. Its
// entries are only ever added at the end and removed from the start. No
// admission, answer or claim depends on what an entry says, only on whether the
// record has room for one more, in all and of the caller.
type DecisionRecord interface {
	// AppendDecision stores decision as the next entry and returns that entry
	// once the disk holds it, with the room that is then left. Any error means
	// that ES must act as if nothing was stored. ErrCommitUnknown says that the
	// entry may be stored all the same: after it this record takes no further
	// entry until it is opened again, because an entry added on top of one the
	// disk may not hold could be left without it. The entry that follows a run's
	// admit is stored even when its caller or the whole record has no room left.
	AppendDecision(ctx context.Context, decision Decision) (StoredDecision, DecisionRoom, error)
	// CheckDecisionRecord returns why the record takes no entry from any caller,
	// as far as the store knows, and otherwise nil: only the next entry shows
	// whether it is stored. After an entry that the disk refused to write, it
	// tries the disk again with a file of its own, so that the answer does not
	// wait for the next entry. It adds nothing to the record.
	CheckDecisionRecord(ctx context.Context) error
	// DecisionRange returns the range of entries the record holds.
	DecisionRange(ctx context.Context) (DecisionRange, error)
	// Decisions calls visit for each entry with a sequence above after, in
	// order. It checks the whole record while it reads: an entry that is
	// missing, or does not name the one before it, ends it with ErrCorrupt.
	Decisions(ctx context.Context, after int64, visit func(StoredDecision) error) error
	// TrimDecisions removes every entry up to and including through, only if
	// the entry with that sequence has that hash, and never the newest entry.
	// It returns the range that is left. After ErrStoredElsewhere what is at the
	// path of the database may still have the entries.
	TrimDecisions(ctx context.Context, through int64, hash [32]byte) (DecisionRange, error)
}

// Database is an open installation database: the floors, the record of
// admission decisions, the run records and the owner's policy.
type Database interface {
	Store
	DecisionRecord
	RunRecords
	OwnerPolicies
}

const (
	// Two queries, each answered from an end of the table: SQLite reads the
	// whole table for a min and a max in one.
	decisionRangeSQL = `SELECT coalesce((SELECT min(sequence) FROM es_decision), 0),
    coalesce((SELECT max(sequence) FROM es_decision), 0)`
	lastDecisionSQL   = `SELECT sequence, entry FROM es_decision ORDER BY sequence DESC LIMIT 1`
	oneDecisionSQL    = `SELECT entry FROM es_decision WHERE sequence = ?`
	listDecisionsSQL  = `SELECT sequence, entry FROM es_decision ORDER BY sequence`
	appendDecisionSQL = `INSERT INTO es_decision (sequence, entry) VALUES (?, ?)`
	oldDecisionsSQL   = `SELECT entry FROM es_decision WHERE sequence <= ?`
	trimDecisionsSQL  = `DELETE FROM es_decision WHERE sequence <= ?`
)

func (s *sqliteStore) AppendDecision(ctx context.Context, decision Decision) (StoredDecision, DecisionRoom, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return StoredDecision{}, DecisionRoom{}, ErrClosed
	}
	if err := s.decisionsStopped(); err != nil {
		return StoredDecision{}, DecisionRoom{}, err
	}
	return s.appendDecision(ctx, decision, nil)
}

// appendDecision stores decision as the next entry, and calls add with the
// stored entry in the same transaction when add is not nil. The caller holds
// mu and has checked that the database is open and that the record is not
// stopped. AppendDecision and AdmitRun share it: the check of the entry, the
// limits, the salt, the count of the caller's entries, the room and what an
// error means for the next entry.
func (s *sqliteStore) appendDecision(ctx context.Context, decision Decision, add decisionAdd) (StoredDecision, DecisionRoom, error) {
	if err := decision.check(); err != nil {
		return StoredDecision{}, DecisionRoom{}, err
	}
	ctx, err := uncancelable(ctx)
	if err != nil {
		return StoredDecision{}, DecisionRoom{}, err
	}
	var stored StoredDecision
	var caller string
	var held int64
	err = s.transaction(ctx, func(ctx context.Context, tx *sql.Tx) error {
		// What became of an admitted run is not left out for want of room: each
		// admit has room of its own, and at most one such entry.
		followsAdmit := decision.Run != nil && decision.Outcome != DecisionAdmit
		installation, before, previous, err := s.loadDecisionEnd(ctx, tx)
		if err != nil && !(followsAdmit && errors.Is(err, ErrRecordFull)) {
			return err
		}
		var salt [16]byte
		rand.Read(salt[:]) // never fails: Go ends the program instead
		now := s.now()
		entry, err := encodeDecision(installation, before.Last+1, previous, now, salt, decision)
		if err != nil {
			return err
		}
		caller = decisionCaller(entry)
		if held := s.entriesOf[caller]; held >= s.maxDecisionsPerCaller && !followsAdmit {
			return fmt.Errorf("%w: %s has %d entries", ErrCallerRoomUsed, caller, held)
		}
		if _, err := tx.ExecContext(ctx, appendDecisionSQL, before.Last+1, entry); err != nil {
			return err
		}
		stored = StoredDecision{Sequence: before.Last + 1, Hash: sha256.Sum256(entry), Entry: entry}
		held = before.Count() + 1
		if add != nil {
			return add(ctx, tx, stored, installation, now)
		}
		return nil
	})
	if err != nil {
		// These four say nothing about the next entry: the first two are about
		// this one, CheckDecisionRecord looks for the third itself, and a run
		// that has a record is about the run.
		if !errors.Is(err, ErrCallerRoomUsed) && !errors.Is(err, ErrDecisionTooLong) && !errors.Is(err, ErrRecordFull) && !errors.Is(err, ErrRunRecorded) {
			// SQLite undoes a refused write when the next transaction begins, and a
			// disk without room can refuse that too, with an error of another kind.
			// The room stays the reason, so that CheckDecisionRecord tries the disk.
			if !errors.Is(s.decisionFailure, errWriteRefused) || errors.Is(err, ErrCommitUnknown) {
				s.decisionFailure = err
			}
		}
		return StoredDecision{}, DecisionRoom{}, err
	}
	s.decisionFailure = nil
	s.entriesOf[caller]++
	return stored, DecisionRoom{Record: s.maxDecisions - held, Caller: s.maxDecisionsPerCaller - s.entriesOf[caller]}, nil
}

// decisionAdd is what a decision write adds to its transaction after the
// entry is stored, if anything.
type decisionAdd func(context.Context, *sql.Tx, StoredDecision, Installation, time.Time) error

func (s *sqliteStore) CheckDecisionRecord(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if err := s.decisionsStopped(); err != nil {
		return err
	}
	if _, _, _, err := s.loadDecisionEnd(ctx, s.conn); err != nil {
		return mapError(err)
	}
	if errors.Is(s.decisionFailure, errWriteRefused) {
		// An entry changes a few pages of the database and of its journal beside
		// the ones it fills. The try writes where the database ends, because a
		// limit on the size of a file refuses only what lies past it.
		size, err := fileSize(filepath.Join(s.dir, FileName))
		if err != nil {
			return err
		}
		if err := tryWrite(s.dir, size, 2*MaxDecisionBytes); err != nil {
			return err
		}
		s.decisionFailure = nil
	}
	return s.decisionFailure
}

// decisionsStopped refuses every entry and every handoff after one whose outcome
// is unknown. The caller holds mu.
func (s *sqliteStore) decisionsStopped() error {
	if errors.Is(s.decisionFailure, ErrCommitUnknown) {
		return fmt.Errorf("%w: of an earlier write, so the record takes no further entry until it is opened again", ErrCommitUnknown)
	}
	return nil
}

// requireNewestFormat refuses a database of an older format for a write of an
// admission decision or of a run: that database still belongs to an older ES.
func requireNewestFormat(ctx context.Context, q queryer) error {
	format, err := loadFormat(ctx, q)
	if err == nil && format < schemaVersion {
		err = fmt.Errorf("%w: its record takes entries of this ES in format %d, and it has format %d", ErrUnavailable, schemaVersion, format)
	}
	return err
}

// loadDecisionEnd reads what the next entry follows: the installation, the
// range of entries and the hash of the newest, zero when there is none. With a
// record that is full it returns ErrRecordFull beside all of them. It refuses a
// database of an older format: an older ES would call the record damaged by an
// entry of this one.
func (s *sqliteStore) loadDecisionEnd(ctx context.Context, q queryer) (installation Installation, held DecisionRange, newest [32]byte, err error) {
	if err := requireNewestFormat(ctx, q); err != nil {
		return installation, held, newest, err
	}
	if installation, err = loadInstallation(ctx, q); err != nil {
		return installation, held, newest, err
	}
	if held, err = loadDecisionRange(ctx, q); err != nil {
		return installation, held, newest, err
	}
	if held.Last > 0 {
		var last int64
		var entry []byte
		if err = q.QueryRowContext(ctx, lastDecisionSQL).Scan(&last, &entry); err != nil {
			return installation, held, newest, err
		}
		newest = sha256.Sum256(entry)
	}
	if held.Count() >= s.maxDecisions {
		return installation, held, newest, fmt.Errorf("%w: it holds %d entries", ErrRecordFull, held.Count())
	}
	return installation, held, newest, nil
}

func (s *sqliteStore) DecisionRange(ctx context.Context) (DecisionRange, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return DecisionRange{}, ErrClosed
	}
	return loadDecisionRange(ctx, s.conn)
}

func (s *sqliteStore) Decisions(ctx context.Context, after int64, visit func(StoredDecision) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	return s.readDecisions(ctx, after, visit)
}

// readDecisions reads the whole record and checks each entry against the one
// before it. The caller holds mu.
func (s *sqliteStore) readDecisions(ctx context.Context, after int64, visit func(StoredDecision) error) (err error) {
	if format, err := loadFormat(ctx, s.conn); err != nil || format < decisionFormat {
		return err
	}
	installation, err := loadInstallation(ctx, s.conn)
	if err != nil {
		return err
	}
	rows, err := s.conn.QueryContext(ctx, listDecisionsSQL)
	if err != nil {
		return mapError(err)
	}
	defer func() {
		if closeErr := rows.Close(); err == nil {
			err = mapError(closeErr)
		}
	}()
	var last StoredDecision
	epoch := int64(1)
	for rows.Next() {
		var next StoredDecision
		if err := rows.Scan(&next.Sequence, &next.Entry); err != nil {
			return mapError(err)
		}
		if last.Sequence != 0 && next.Sequence != last.Sequence+1 {
			return fmt.Errorf("%w: the record of admission decisions goes from entry %d to entry %d", ErrCorrupt, last.Sequence, next.Sequence)
		}
		if epoch, err = checkDecision(installation, last, next, epoch); err != nil {
			return err
		}
		next.Hash = sha256.Sum256(next.Entry)
		if next.Sequence > after {
			if err := visit(next); err != nil {
				return err
			}
		}
		last = next
	}
	return mapError(rows.Err())
}

func (s *sqliteStore) TrimDecisions(ctx context.Context, through int64, hash [32]byte) (DecisionRange, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return DecisionRange{}, ErrClosed
	}
	var held DecisionRange
	var removed map[string]int64
	err := s.commandWrite(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		if held, err = loadDecisionRange(ctx, tx); err != nil {
			return err
		}
		if through < max(held.First, 1) || through > held.Last {
			return fmt.Errorf("%w: no entry %d", ErrNotInRecord, through)
		}
		var entry []byte
		if err := tx.QueryRowContext(ctx, oneDecisionSQL, through).Scan(&entry); err != nil {
			return err
		}
		if sha256.Sum256(entry) != hash {
			return fmt.Errorf("%w: entry %d has the hash %s", ErrNotInRecord, through, DigestText(sha256.Sum256(entry)))
		}
		if through >= held.Last {
			return fmt.Errorf("%w that a trim can remove: entry %d is the newest, and the next entry names it", ErrNotInRecord, through)
		}
		if removed, err = countOldDecisions(ctx, tx, through); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, trimDecisionsSQL, through); err != nil {
			return err
		}
		held, err = loadDecisionRange(ctx, tx)
		return err
	})
	if err != nil {
		return DecisionRange{}, err
	}
	for caller, entries := range removed {
		s.entriesOf[caller] -= entries
	}
	return held, nil
}

// countOldDecisions says how many of the entries up to number through each
// caller has.
func countOldDecisions(ctx context.Context, tx *sql.Tx, through int64) (map[string]int64, error) {
	rows, err := tx.QueryContext(ctx, oldDecisionsSQL, through)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entriesOf := map[string]int64{}
	for rows.Next() {
		var entry sql.RawBytes
		if err := rows.Scan(&entry); err != nil {
			return nil, err
		}
		entriesOf[decisionCaller(entry)]++
	}
	return entriesOf, rows.Err()
}

func loadDecisionRange(ctx context.Context, q queryer) (DecisionRange, error) {
	if format, err := loadFormat(ctx, q); err != nil || format < decisionFormat {
		return DecisionRange{}, err
	}
	var held DecisionRange
	if err := q.QueryRowContext(ctx, decisionRangeSQL).Scan(&held.First, &held.Last); err != nil {
		return DecisionRange{}, mapError(err)
	}
	return held, nil
}

// check refuses a decision whose parts contradict each other. It is ES's
// error, not the request's: such an entry would explain nothing.
func (d Decision) check() error {
	stopped := d.Stage != "" && d.Answer != nil
	switch {
	case d.Operation != DecisionPrepare && d.Operation != DecisionSubmit:
		return fmt.Errorf("a decision about %q", d.Operation)
	case d.Outcome == DecisionAdmit && (d.Stage != "" || d.Answer != nil):
		return errors.New("an admit names no stage and no answer")
	case d.Outcome == DecisionAdmit && (d.Operation == DecisionSubmit) != (d.Run != nil):
		return errors.New("an admit names a run for :submit and none for :prepare")
	case d.Outcome == DecisionRefuse && !stopped:
		return errors.New("a refusal names its stage and its answer")
	case d.Outcome == DecisionUnknown && (!stopped || d.Run == nil):
		return errors.New("an unknown outcome names its stage, its answer and its run")
	case d.Outcome != DecisionAdmit && d.Outcome != DecisionRefuse && d.Outcome != DecisionUnknown:
		return fmt.Errorf("a decision with the outcome %q", d.Outcome)
	}
	return nil
}

// encodeDecision returns the bytes of the entry that stores decision.
func encodeDecision(installation Installation, sequence int64, previous [32]byte, now time.Time, salt [16]byte, decision Decision) ([]byte, error) {
	entry, err := json.Marshal(decisionEntry{
		Schema:       decisionSchemaID{Name: DecisionSchemaName, Version: DecisionSchemaVersion},
		Sequence:     sequence,
		Previous:     DigestText(previous),
		Installation: decisionInstallation{ID: hex.EncodeToString(installation.ID[:]), Epoch: installation.Epoch},
		Time:         now.UTC().Format(decisionTimeFormat),
		Salt:         hex.EncodeToString(salt[:]),
		Decision:     decision,
	})
	if err != nil {
		return nil, fmt.Errorf("encode the entry: %v", err)
	}
	if len(entry) > MaxDecisionBytes {
		return nil, fmt.Errorf("%w: it has %d bytes, and the record takes at most %d", ErrDecisionTooLong, len(entry), MaxDecisionBytes)
	}
	return entry, nil
}

// checkDecision checks the start of a stored entry, up to its installation's
// epoch, against its row, the entry before it and the installation, and
// returns that epoch. The oldest entry left after a trim names one the record
// no longer holds, so only the form of that name is checked. An epoch never
// goes down along the record.
func checkDecision(installation Installation, last, next StoredDecision, epoch int64) (int64, error) {
	damaged := func(what string) (int64, error) {
		return 0, fmt.Errorf("%w: entry %d of the record of admission decisions %s", ErrCorrupt, next.Sequence, what)
	}
	rest, ok := cutDecisionStart(next, DecisionSchemaVersion)
	if !ok {
		rest, ok = cutDecisionStart(next, earlierDecisionSchemaVersion)
	}
	if !ok || len(rest) < len(digestLabel)+2*sha256.Size {
		return damaged("does not begin as one")
	}
	previous := string(rest[:len(digestLabel)+2*sha256.Size])
	switch named, err := ParseDigest(previous); {
	case err != nil:
		return damaged("names no entry before it")
	case next.Sequence == 1 && named != [32]byte{}:
		return damaged("names an entry before the first")
	case last.Sequence != 0 && named != last.Hash:
		return damaged("does not name the entry before it: one of the two was changed")
	}
	rest, ok = bytes.CutPrefix(rest[len(previous):], []byte(`","installation":{"id":"`+hex.EncodeToString(installation.ID[:])+`","epoch":`))
	if !ok {
		return damaged("is of another installation")
	}
	digits, _, ok := bytes.Cut(rest, []byte(`},"time":"`))
	named, err := strconv.ParseInt(string(digits), 10, 64)
	if !ok || err != nil || named < epoch || named > installation.Epoch {
		return damaged("names an epoch out of order")
	}
	return named, nil
}

// cutDecisionStart returns what follows the start of an entry of version, up
// to the digest it names.
func cutDecisionStart(entry StoredDecision, version string) ([]byte, bool) {
	return bytes.CutPrefix(entry.Entry, []byte(`{"schema":{"name":"`+DecisionSchemaName+`","version":"`+version+`"},"sequence":`+
		strconv.FormatInt(entry.Sequence, 10)+`,"previous":"`))
}

// decisionCaller returns the SPIFFE ID of the caller that a stored entry names.
// JSON puts a backslash before each quote inside a text, so these bytes are only
// where the entry's own field begins, and a SPIFFE ID has no character that JSON
// writes in another way.
func decisionCaller(entry []byte) string {
	_, rest, _ := bytes.Cut(entry, []byte(`"caller":"`))
	caller, _, _ := bytes.Cut(rest, []byte(`"`))
	return string(caller)
}

// DigestText writes a SHA-256 as entries do.
func DigestText(digest [32]byte) string {
	return digestLabel + hex.EncodeToString(digest[:])
}

// ParseDigest reads a SHA-256 written by DigestText.
func ParseDigest(text string) ([32]byte, error) {
	var digest [32]byte
	raw, err := hex.DecodeString(text[min(len(digestLabel), len(text)):])
	if err != nil || copy(digest[:], raw) != len(digest) || DigestText(digest) != text {
		return [32]byte{}, fmt.Errorf("%q is not a digest written as sha256: and 64 lowercase hexadecimal digits", text)
	}
	return digest, nil
}
