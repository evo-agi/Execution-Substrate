// Package contract holds what ES and MAGS, the Model Access Governance
// Service, must agree on: the allowance of a run and its run token
// (.docs/system_overview/egress_lanes.md, section 7). It names no model API and
// no model, and holds no costs: ES copies the owner's settings for them and
// checks only their form.
package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// Schema names the format of a payload
// (.docs/system_overview/naming.md, section 5).
type Schema struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// AllowanceSchema is the format of an Allowance.
var AllowanceSchema = Schema{Name: "execution-substrate.model-access-allowance", Version: "v1"}

// Allowance is what ES tells MAGS about one run before the run starts.
type Allowance struct {
	Schema         Schema           `json:"schema"`
	Run            Run              `json:"run"`
	Lane           string           `json:"lane"`
	ModelAPIs      []ModelAPIAccess `json:"model_apis"`
	MaxRunSpendUSD string           `json:"max_run_spend_usd"`
	// EndsAt is the time from which MAGS refuses the run, in UTC and whole
	// seconds. Every allowance has one.
	EndsAt string `json:"ends_at"`
}

// Run is the run that an allowance is for.
type Run struct {
	ID string `json:"id"`
	// TokenDigest is the digest of the whole run token.
	TokenDigest string `json:"token_digest"`
}

// ModelAPIAccess is what a run may ask of one model API.
type ModelAPIAccess struct {
	API     string   `json:"api"`
	KeyName string   `json:"key_name"`
	Models  []string `json:"models"`
}

// MaxAllowanceTime is the longest time from now at which MAGS lets an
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

// ValidName reports whether text can name a lane, a model API or a vendor key.
// ES holds the names of its lanes to the same rule.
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

// Terms are the parsed values of a valid allowance.
type Terms struct {
	MaxRunSpend Amount
	EndsAt      time.Time
}

// Validate checks everything about an allowance that does not depend on the
// time or on what MAGS holds.
func (a Allowance) Validate() (Terms, error) {
	if a.Schema != AllowanceSchema {
		return Terms{}, fmt.Errorf("schema %s/%s is not %s/%s", a.Schema.Name, a.Schema.Version, AllowanceSchema.Name, AllowanceSchema.Version)
	}
	if !ValidRunID(a.Run.ID) {
		return Terms{}, fmt.Errorf("run.id %q is not a run ID of ES", a.Run.ID)
	}
	if !digestPattern.MatchString(a.Run.TokenDigest) {
		return Terms{}, errors.New("run.token_digest is not \"sha256:\" and 64 lower-case hexadecimal digits")
	}
	if !ValidName(a.Lane) {
		return Terms{}, fmt.Errorf("lane %q is not a lane name", a.Lane)
	}
	if len(a.ModelAPIs) == 0 {
		return Terms{}, errors.New("model_apis is empty: a run without a model API gets no allowance")
	}
	seen := map[string]bool{}
	for _, access := range a.ModelAPIs {
		if !ValidName(access.API) {
			return Terms{}, fmt.Errorf("api %q is not the name of a model API", access.API)
		}
		if seen[access.API] {
			return Terms{}, fmt.Errorf("model API %q is listed twice", access.API)
		}
		seen[access.API] = true
		if !ValidName(access.KeyName) {
			return Terms{}, fmt.Errorf("key_name %q is not a key name", access.KeyName)
		}
		if len(access.Models) == 0 {
			return Terms{}, fmt.Errorf("model API %q lists no model", access.API)
		}
		for i, model := range access.Models {
			if model == "" || slices.Contains(access.Models[:i], model) {
				return Terms{}, fmt.Errorf("model API %q lists an empty or repeated model name", access.API)
			}
		}
	}
	spend, err := ParseSpendCap(a.MaxRunSpendUSD)
	if err != nil {
		return Terms{}, err
	}
	end, err := parseTime(a.EndsAt)
	if err != nil {
		return Terms{}, err
	}
	return Terms{MaxRunSpend: spend, EndsAt: end}, nil
}

// Access returns what the allowance gives for one model API.
func (a Allowance) Access(api string) (ModelAPIAccess, bool) {
	for _, access := range a.ModelAPIs {
		if access.API == api {
			return access, true
		}
	}
	return ModelAPIAccess{}, false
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
	// Marshal cannot fail: every field is text.
	encoded, _ := json.Marshal(a)
	return encoded
}

func tooLong(encoded []byte) error {
	return fmt.Errorf("the allowance takes %d bytes, more than %d: list fewer models", len(encoded), MaxAllowanceBytes)
}

// DecodeAllowance reads the bytes that Encode writes and refuses all others.
// So a repeated key, a key in another letter case, an unknown field or a
// second document cannot give two readers two different allowances.
func DecodeAllowance(encoded []byte) (Allowance, Terms, error) {
	if len(encoded) > MaxAllowanceBytes {
		return Allowance{}, Terms{}, tooLong(encoded)
	}
	var a Allowance
	if err := json.Unmarshal(encoded, &a); err != nil {
		return Allowance{}, Terms{}, fmt.Errorf("the allowance is not JSON of the expected form: %w", err)
	}
	terms, err := a.Validate()
	if err != nil {
		return Allowance{}, Terms{}, err
	}
	if !bytes.Equal(a.canonical(), encoded) {
		return Allowance{}, Terms{}, errors.New("the allowance is not in its one accepted encoding: send the bytes that Allowance.Encode returns")
	}
	return a, terms, nil
}
