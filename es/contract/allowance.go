// Package contract holds what ES and the service behind a door must agree on:
// the allowance of a run and its run token
// (.docs/system_overview/egress_lanes.md, section 7). What a door does with a
// run is not here: ES passes the owner's settings for it on unread.
package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// Schema names the format of a payload
// (.docs/system_overview/naming.md, section 5).
type Schema struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// AllowanceSchema is the format of an Allowance.
var AllowanceSchema = Schema{Name: "execution-substrate.run-allowance", Version: "v1"}

// Allowance is what ES tells the door of a run's lane about the run before the
// run starts.
type Allowance struct {
	Schema Schema `json:"schema"`
	Run    Run    `json:"run"`
	Lane   string `json:"lane"`
	// DoorSettings is the object that the owner wrote for the door of the
	// lane. Only the door knows what may be in it.
	DoorSettings json.RawMessage `json:"door_settings"`
	// EndsAt is the time from which the door refuses the run, in UTC and whole
	// seconds. Every allowance has one.
	EndsAt string `json:"ends_at"`
}

// Run is the run that an allowance is for.
type Run struct {
	ID string `json:"id"`
	// TokenDigest is the digest of the whole run token.
	TokenDigest string `json:"token_digest"`
}

// MaxAllowanceTime is the longest time from now at which a door lets an
// allowance end.
const MaxAllowanceTime = 7 * 24 * time.Hour

// MaxAllowanceBytes is the most that one encoded allowance may take.
const MaxAllowanceBytes = 16 << 10

const timeFormat = "2006-01-02T15:04:05Z"

var (
	runIDPattern  = regexp.MustCompile(`^run-[0-9a-f]{16}$`)
	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidRunID reports whether text has the form of ES's run IDs. Only a run ID
// of this form ever becomes part of a path.
func ValidRunID(text string) bool { return runIDPattern.MatchString(text) }

// ValidName reports whether text can name a lane.
func ValidName(text string) bool { return namePattern.MatchString(text) }

// FormatTime writes a time the way an allowance does, without its fraction of
// a second.
func FormatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

func parseTime(text string) (time.Time, error) {
	parsed, err := time.Parse(timeFormat, text)
	if err != nil || FormatTime(parsed) != text {
		return time.Time{}, fmt.Errorf("ends_at %q is not a UTC time such as \"2027-01-02T15:04:05Z\"", text)
	}
	return parsed, nil
}

// Validate checks everything about an allowance that depends neither on the
// time nor on the door. It returns when the allowance ends.
func (a Allowance) Validate() (time.Time, error) {
	if a.Schema != AllowanceSchema {
		return time.Time{}, fmt.Errorf("schema %s/%s is not %s/%s", a.Schema.Name, a.Schema.Version, AllowanceSchema.Name, AllowanceSchema.Version)
	}
	if !ValidRunID(a.Run.ID) {
		return time.Time{}, fmt.Errorf("run.id %q is not a run ID of ES", a.Run.ID)
	}
	if !digestPattern.MatchString(a.Run.TokenDigest) {
		return time.Time{}, errors.New("run.token_digest is not \"sha256:\" and 64 lower-case hexadecimal digits")
	}
	if !ValidName(a.Lane) {
		return time.Time{}, fmt.Errorf("lane %q is not a lane name", a.Lane)
	}
	if !json.Valid(a.DoorSettings) || bytes.TrimLeft(a.DoorSettings, " \t\r\n")[0] != '{' {
		return time.Time{}, errors.New("door_settings is not a JSON object")
	}
	return parseTime(a.EndsAt)
}

// Encode returns the only accepted bytes of a valid allowance.
func (a Allowance) Encode() ([]byte, error) {
	if _, err := a.Validate(); err != nil {
		return nil, err
	}
	encoded := a.canonical()
	if len(encoded) > MaxAllowanceBytes {
		return nil, tooLong(encoded)
	}
	return encoded, nil
}

func (a Allowance) canonical() []byte {
	// Marshal cannot fail: Validate has seen that the settings are JSON.
	encoded, _ := json.Marshal(a)
	return encoded
}

func tooLong(encoded []byte) error {
	return fmt.Errorf("the allowance takes %d bytes, more than %d: shorten door_settings", len(encoded), MaxAllowanceBytes)
}

// DecodeAllowance reads the bytes that Encode writes and refuses all others.
// So a repeated key, a key in another letter case, an unknown field or a
// second document cannot give two readers two different allowances. Inside
// DoorSettings only the door can hold a document to that.
func DecodeAllowance(encoded []byte) (allowance Allowance, endsAt time.Time, err error) {
	if len(encoded) > MaxAllowanceBytes {
		return Allowance{}, time.Time{}, tooLong(encoded)
	}
	var a Allowance
	if err := json.Unmarshal(encoded, &a); err != nil {
		return Allowance{}, time.Time{}, fmt.Errorf("the allowance is not JSON of the expected form: %w", err)
	}
	endsAt, err = a.Validate()
	if err != nil {
		return Allowance{}, time.Time{}, err
	}
	if !bytes.Equal(a.canonical(), encoded) {
		return Allowance{}, time.Time{}, errors.New("the allowance is not in its one accepted encoding: send the bytes that Allowance.Encode returns")
	}
	return a, endsAt, nil
}
