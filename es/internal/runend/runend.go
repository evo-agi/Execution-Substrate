// Package runend is the record of how a run ended (contracts.md section 12A),
// for the runtime supervisor, which writes it once the run has ended, and for
// ES, which believes it before it believes Nomad.
package runend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// FileName is the record's name in the run's platform folder.
	FileName      = "run-ended.json"
	SchemaName    = "execution-substrate.run-end"
	SchemaVersion = "v1"

	// MaximumBytes is far more than a record takes.
	MaximumBytes = 4 << 10

	maximumExitCode = 255
)

// End is how a run ended.
type End struct {
	// AllocationID is Nomad's name for the allocation that held the run's one
	// start.
	AllocationID string
	ExitCode     int
}

type schema struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type record struct {
	Schema       schema `json:"schema"`
	RunID        string `json:"run_id"`
	AllocationID string `json:"allocation_id"`
	// ExitCode is a pointer so that a record without one does not read as 0.
	ExitCode *int `json:"exit_code"`
}

// Format returns the record of the end of the run runID.
func Format(runID string, end End) ([]byte, error) {
	record := record{
		Schema:       schema{Name: SchemaName, Version: SchemaVersion},
		RunID:        runID,
		AllocationID: end.AllocationID,
		ExitCode:     &end.ExitCode,
	}
	if err := record.check(runID); err != nil {
		return nil, err
	}
	content, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	return append(content, '\n'), nil
}

// Parse reads a record and refuses one that is not whole, or not of the run
// runID.
func Parse(content []byte, runID string) (End, error) {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	var record record
	if err := decoder.Decode(&record); err != nil {
		return End{}, fmt.Errorf("run end record is not valid JSON: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return End{}, fmt.Errorf("run end record has text after its end")
	}
	if err := record.check(runID); err != nil {
		return End{}, err
	}
	return End{AllocationID: record.AllocationID, ExitCode: *record.ExitCode}, nil
}

func (record record) check(runID string) error {
	switch {
	case record.Schema != schema{Name: SchemaName, Version: SchemaVersion}:
		return fmt.Errorf("run end record has the schema %q %q, not %q %q", record.Schema.Name, record.Schema.Version, SchemaName, SchemaVersion)
	case runID == "" || record.RunID != runID:
		return fmt.Errorf("run end record is about the run %q, not %q", record.RunID, runID)
	case record.AllocationID == "":
		return fmt.Errorf("run end record names no allocation")
	case record.ExitCode == nil:
		return fmt.Errorf("run end record has no exit code")
	case *record.ExitCode < 0 || *record.ExitCode > maximumExitCode:
		return fmt.Errorf("run end record has the exit code %d, which no process ends with", *record.ExitCode)
	}
	return nil
}
