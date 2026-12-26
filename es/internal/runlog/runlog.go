// Package runlog tells whether a run's log is complete (contracts.md section 8).
// The supervisor sees all that the run prints and leaves a record of the log that
// Docker makes of it, and ES compares the log it gets from Nomad with that record.
package runlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"unicode/utf8"
)

const (
	// RecordFileName is the record's name in the run's platform folder.
	RecordFileName = "stdout-record.json"
	SchemaName     = "execution-substrate.stdout-record"
	SchemaVersion  = "v1"

	// MaximumBytes is the most stdout ES returns for a run. It is below what
	// Nomad always keeps of a longer log, so a log whose start Nomad has
	// dropped is over it.
	MaximumBytes = 64 << 20

	// MaximumRecordBytes is far more than a record takes.
	MaximumRecordBytes = 4 << 10

	// dockerPartBytes is how much of a line Docker passes on at once. It passes
	// on less only at a line break and when the container ends.
	dockerPartBytes = 16 << 10
)

// Sum is the length and the SHA-256 of a log, or of a part of one.
type Sum struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Tally sums up a log as it is written to it.
type Tally struct {
	bytes  int64
	digest hash.Hash
}

func NewTally() *Tally {
	return &Tally{digest: sha256.New()}
}

// Write never fails.
func (tally *Tally) Write(log []byte) (int, error) {
	tally.bytes += int64(len(log))
	return tally.digest.Write(log)
}

// Sum is the sum of what was written so far.
func (tally *Tally) Sum() Sum {
	return Sum{Bytes: tally.bytes, SHA256: hex.EncodeToString(tally.digest.Sum(nil))}
}

// DockerLog sums up the log that Docker makes of the output written to it.
type DockerLog struct {
	passedOn *Tally
	// kept is the start of a part that is not finished yet.
	kept []byte
}

func NewDockerLog() *DockerLog {
	return &DockerLog{passedOn: NewTally()}
}

// Write never fails.
func (log *DockerLog) Write(output []byte) (int, error) {
	for rest := output; len(rest) > 0; {
		piece := rest[:min(len(rest), dockerPartBytes-len(log.kept))]
		lineEnd := bytes.IndexByte(piece, '\n') + 1
		if lineEnd > 0 {
			piece = piece[:lineEnd]
		}
		log.kept = append(log.kept, piece...)
		rest = rest[len(piece):]
		if lineEnd > 0 || len(log.kept) == dockerPartBytes {
			log.passOn()
		}
	}
	return len(output), nil
}

// passOn passes the kept part on. Docker looks at each part by itself and writes
// each byte in it that is not valid UTF-8 as U+FFFD, so it does that also to a
// character that two parts share.
func (log *DockerLog) passOn() {
	part := log.kept
	if !utf8.Valid(part) {
		part = []byte(string(bytes.Runes(part)))
	}
	_, _ = log.passedOn.Write(part)
	log.kept = log.kept[:0]
}

// Sum is the sum of what Docker has passed on so far.
func (log *DockerLog) Sum() Sum {
	return log.passedOn.Sum()
}

// End ends the container: Docker then passes on what it still keeps of a last
// line without a line break. It returns the sum of the whole log.
func (log *DockerLog) End() Sum {
	log.passOn()
	return log.Sum()
}

// Schema names the format of a record.
type Schema struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Record says what the log of a run is when nothing of it is missing.
type Record struct {
	Schema Schema `json:"schema"`
	RunID  string `json:"run_id"`
	// AllocationID is Nomad's name for the start of the run that the record is
	// about. The log of another start is not what this one printed.
	AllocationID string `json:"allocation_id"`
	// Log is the sum of the whole log.
	Log Sum `json:"log"`
}

func NewRecord(runID string, allocationID string, log Sum) Record {
	return Record{
		Schema:       Schema{Name: SchemaName, Version: SchemaVersion},
		RunID:        runID,
		AllocationID: allocationID,
		Log:          log,
	}
}

// ParseRecord reads a record and refuses one that is not whole, or not of the
// run runID and its start allocationID.
func ParseRecord(content []byte, runID string, allocationID string) (Record, error) {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	var record Record
	if err := decoder.Decode(&record); err != nil {
		return Record{}, fmt.Errorf("stdout record is not valid JSON: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Record{}, fmt.Errorf("stdout record has text after its end")
	}
	switch {
	case record.Schema != Schema{Name: SchemaName, Version: SchemaVersion}:
		return Record{}, fmt.Errorf("stdout record has the schema %q %q, not %q %q", record.Schema.Name, record.Schema.Version, SchemaName, SchemaVersion)
	case runID == "" || record.RunID != runID:
		return Record{}, fmt.Errorf("stdout record is about the run %q, not %q", record.RunID, runID)
	case allocationID == "" || record.AllocationID != allocationID:
		return Record{}, fmt.Errorf("stdout record is about the allocation %q, not %q", record.AllocationID, allocationID)
	case record.Log.Bytes < 0:
		return Record{}, fmt.Errorf("stdout record has a negative length")
	}
	return record, nil
}
