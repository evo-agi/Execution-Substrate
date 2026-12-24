// Package runlog tells whether a copy of what a run printed is complete
// (contracts.md section 8). The supervisor counts the run's stdout and leaves a
// record of it, and ES compares the log it gets from Nomad with that record.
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

	// dockerPartBytes is how much of a line without a line break Docker passes
	// on at once.
	dockerPartBytes = 16 << 10
)

// Tally counts output as it is written to it. Docker writes a byte that is not
// valid UTF-8 as the three bytes of U+FFFD, so the digest is over the ASCII
// bytes alone, which every copy keeps as they are.
type Tally struct {
	bytes int64
	ascii hash.Hash
	// lines is the digest up to the last line break, and unfinished is how many
	// bytes came after it.
	lines      string
	unfinished int64
}

func NewTally() *Tally {
	return &Tally{ascii: sha256.New()}
}

// Write never fails.
func (tally *Tally) Write(output []byte) (int, error) {
	end := bytes.LastIndexByte(output, '\n') + 1
	if end > 0 {
		tally.add(output[:end])
		tally.lines, tally.unfinished = tally.asciiDigest(), 0
	}
	tally.add(output[end:])
	return len(output), nil
}

func (tally *Tally) add(output []byte) {
	tally.bytes += int64(len(output))
	tally.unfinished += int64(len(output))
	for start := 0; start < len(output); {
		end := start
		for end < len(output) && output[end] < 0x80 {
			end++
		}
		_, _ = tally.ascii.Write(output[start:end])
		for end < len(output) && output[end] >= 0x80 {
			end++
		}
		start = end
	}
}

// Bytes is the length of the output so far.
func (tally *Tally) Bytes() int64 {
	return tally.bytes
}

// CopiedBeforeTheEnd says that log is all that a copy can have before the
// container ends, when the run printed what tally holds: Docker keeps a last
// line without a line break until then, but for each full part of it.
func (tally *Tally) CopiedBeforeTheEnd(log *Tally) bool {
	return log.lines == tally.lines && log.bytes >= tally.bytes-tally.unfinished%dockerPartBytes
}

// Schema names the format of a record.
type Schema struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Record says what a run printed to its stdout.
type Record struct {
	Schema Schema `json:"schema"`
	RunID  string `json:"run_id"`
	// AllocationID is Nomad's name for the start of the run that the record is
	// about. The log of another start is not what this one printed.
	AllocationID string `json:"allocation_id"`
	Bytes        int64  `json:"bytes"`
	ASCIISHA256  string `json:"ascii_sha256"`
}

// NewRecord is the record of a run that printed what tally holds.
func NewRecord(runID string, allocationID string, tally *Tally) Record {
	return Record{
		Schema:       Schema{Name: SchemaName, Version: SchemaVersion},
		RunID:        runID,
		AllocationID: allocationID,
		Bytes:        tally.bytes,
		ASCIISHA256:  tally.asciiDigest(),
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
	case record.Bytes < 0:
		return Record{}, fmt.Errorf("stdout record has a negative length")
	}
	return record, nil
}

// Complete says that log is everything the run printed. A part that is missing
// goes unnoticed only when it has no ASCII byte and Docker made the rest of the
// log longer by at least as much.
func (record Record) Complete(log *Tally) bool {
	return log.bytes >= record.Bytes && log.asciiDigest() == record.ASCIISHA256
}

func (tally *Tally) asciiDigest() string {
	return hex.EncodeToString(tally.ascii.Sum(nil))
}
