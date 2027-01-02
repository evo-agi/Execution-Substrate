package ownershipnorm

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	MarkerFileName = "ownership-normalization.json"
	SchemaName     = "execution-substrate.es.runtime-ownership-normalization"
	SchemaVersion  = "v2"
	MarkerStatus   = "normalized"

	// oldSchema is the schema_version of version 1 of the marker, which does
	// not say how the workload ended. A supervisor that an older ES staged
	// still writes it.
	oldSchema = SchemaName + ".v1"
)

// WorkloadEnd is how a run's workload ended (contracts.md section 9).
type WorkloadEnd string

const (
	WorkloadExited       WorkloadEnd = "exited"
	WorkloadKilled       WorkloadEnd = "killed"
	WorkloadTimedOut     WorkloadEnd = "timed_out"
	WorkloadStopped      WorkloadEnd = "stopped"
	WorkloadIdentityLost WorkloadEnd = "identity_lost"

	// WorkloadEndNotRecorded is the end of a run whose marker or retained
	// result is from before the end was recorded. No marker names it.
	WorkloadEndNotRecorded WorkloadEnd = "not_recorded"
)

// ResultMayBeIncomplete says that the workload may have been stopped while it
// was writing its result: only one that ended by itself was not.
func (end WorkloadEnd) ResultMayBeIncomplete() bool {
	return end != WorkloadExited
}

// Recorded says that end is one a marker can name.
func (end WorkloadEnd) Recorded() bool {
	switch end {
	case WorkloadExited, WorkloadKilled, WorkloadTimedOut, WorkloadStopped, WorkloadIdentityLost:
		return true
	default:
		return false
	}
}

type ValidationMode string

const (
	ValidationModeAlphaCompatibility ValidationMode = "alpha_compatibility"
	ValidationModeNonRootRequired    ValidationMode = "non_root_required"
)

var requiredPaths = []string{
	"run/platform",
	"run/work",
	"run/result",
}

// Schema names the format of a marker.
type Schema struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Marker is the marker in the version this package writes, and in version 1,
// which has OldSchema in place of Schema and WorkloadEnd.
type Marker struct {
	Schema          *Schema     `json:"schema,omitempty"`
	OldSchema       string      `json:"schema_version,omitempty"`
	Status          string      `json:"status"`
	RunID           string      `json:"run_id"`
	TargetUID       *int        `json:"target_uid"`
	TargetGID       *int        `json:"target_gid"`
	PathsNormalized []string    `json:"paths_normalized"`
	WorkloadEnd     WorkloadEnd `json:"workload_end,omitempty"`
	CompletedAt     string      `json:"completed_at"`
}

// End is how the workload of a valid marker's run ended.
func (marker Marker) End() WorkloadEnd {
	if marker.WorkloadEnd == "" {
		return WorkloadEndNotRecorded
	}
	return marker.WorkloadEnd
}

type ValidationOptions struct {
	RunID         string
	ExpectedUID   *int
	ExpectedGID   *int
	RequireMarker bool
}

type ValidationResult struct {
	Mode                ValidationMode
	MarkerPresent       bool
	MarkerValid         bool
	TargetOwnerChecked  bool
	TargetOwnerVerified bool
}

func MarkerPath(platformDir string) string {
	return filepath.Join(platformDir, MarkerFileName)
}

func RequiredPaths() []string {
	return append([]string(nil), requiredPaths...)
}

func NewNormalizedMarker(runID string, targetUID int, targetGID int, end WorkloadEnd, completedAt time.Time) Marker {
	return Marker{
		Schema:          &Schema{Name: SchemaName, Version: SchemaVersion},
		Status:          MarkerStatus,
		RunID:           strings.TrimSpace(runID),
		TargetUID:       intPtr(targetUID),
		TargetGID:       intPtr(targetGID),
		PathsNormalized: RequiredPaths(),
		WorkloadEnd:     end,
		CompletedAt:     completedAt.UTC().Format(time.RFC3339),
	}
}

func Validate(marker Marker, options ValidationOptions) error {
	_, err := ValidateState(&marker, options)
	return err
}

func ValidateState(marker *Marker, options ValidationOptions) (ValidationResult, error) {
	options, mode, err := normalizeValidationOptions(options)
	result := ValidationResult{
		Mode:               mode,
		MarkerPresent:      marker != nil,
		TargetOwnerChecked: options.ExpectedUID != nil && options.ExpectedGID != nil,
	}
	if err != nil {
		return result, err
	}
	if marker == nil {
		if options.RequireMarker {
			return result, fmt.Errorf("ownership-normalization marker is required for non-root-required validation")
		}
		return result, nil
	}

	if err := validateMarkerStructure(*marker, options); err != nil {
		return result, err
	}
	result.MarkerValid = true
	if !result.TargetOwnerChecked {
		return result, nil
	}
	if *marker.TargetUID != *options.ExpectedUID {
		return result, fmt.Errorf(
			"ownership-normalization marker target_uid %d does not match expected %d",
			*marker.TargetUID,
			*options.ExpectedUID,
		)
	}
	if *marker.TargetGID != *options.ExpectedGID {
		return result, fmt.Errorf(
			"ownership-normalization marker target_gid %d does not match expected %d",
			*marker.TargetGID,
			*options.ExpectedGID,
		)
	}
	result.TargetOwnerVerified = true
	return result, nil
}

func validateMarkerStructure(marker Marker, options ValidationOptions) error {
	if err := validateMarkerSchema(marker); err != nil {
		return err
	}
	if strings.TrimSpace(marker.Status) != MarkerStatus {
		return fmt.Errorf("ownership-normalization marker status must be %q", MarkerStatus)
	}
	if strings.TrimSpace(marker.RunID) == "" {
		return fmt.Errorf("ownership-normalization marker run_id is missing")
	}
	if options.RunID != "" && strings.TrimSpace(marker.RunID) != options.RunID {
		return fmt.Errorf("ownership-normalization marker run_id %q does not match %q", marker.RunID, options.RunID)
	}
	if marker.TargetUID == nil {
		return fmt.Errorf("ownership-normalization marker target_uid is missing")
	}
	if *marker.TargetUID < 0 {
		return fmt.Errorf("ownership-normalization marker target_uid must be non-negative")
	}
	if marker.TargetGID == nil {
		return fmt.Errorf("ownership-normalization marker target_gid is missing")
	}
	if *marker.TargetGID < 0 {
		return fmt.Errorf("ownership-normalization marker target_gid must be non-negative")
	}
	if strings.TrimSpace(marker.CompletedAt) == "" {
		return fmt.Errorf("ownership-normalization marker completed_at is missing")
	}
	if _, err := time.Parse(time.RFC3339, marker.CompletedAt); err != nil {
		return fmt.Errorf("ownership-normalization marker completed_at is not RFC3339: %w", err)
	}

	observedPaths := make([]string, 0, len(marker.PathsNormalized))
	for _, path := range marker.PathsNormalized {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		observedPaths = append(observedPaths, path)
	}
	if len(observedPaths) == 0 {
		return fmt.Errorf("ownership-normalization marker paths_normalized is missing")
	}
	for _, requiredPath := range requiredPaths {
		if !slices.Contains(observedPaths, requiredPath) {
			return fmt.Errorf("ownership-normalization marker is missing required path %q", requiredPath)
		}
	}
	return nil
}

// validateMarkerSchema accepts exactly the two versions of the marker, each
// with its own fields.
func validateMarkerSchema(marker Marker) error {
	if marker.Schema == nil {
		if marker.OldSchema != oldSchema {
			return fmt.Errorf("ownership-normalization marker names no known schema")
		}
		if marker.WorkloadEnd != "" {
			return fmt.Errorf("ownership-normalization marker of version 1 has workload_end %q", marker.WorkloadEnd)
		}
		return nil
	}
	if *marker.Schema != (Schema{Name: SchemaName, Version: SchemaVersion}) || marker.OldSchema != "" {
		return fmt.Errorf("ownership-normalization marker names no known schema")
	}
	if !marker.WorkloadEnd.Recorded() {
		return fmt.Errorf("ownership-normalization marker workload_end %q is not known", marker.WorkloadEnd)
	}
	return nil
}

func normalizeValidationOptions(options ValidationOptions) (ValidationOptions, ValidationMode, error) {
	mode := ValidationModeAlphaCompatibility
	if options.RequireMarker {
		mode = ValidationModeNonRootRequired
	}
	hasExpectedUID := options.ExpectedUID != nil
	hasExpectedGID := options.ExpectedGID != nil
	if hasExpectedUID != hasExpectedGID {
		return ValidationOptions{}, mode, fmt.Errorf("expected_uid and expected_gid must be supplied together")
	}
	if mode == ValidationModeNonRootRequired && !hasExpectedUID {
		return ValidationOptions{}, mode, fmt.Errorf("non-root-required validation requires expected_uid and expected_gid")
	}
	return options, mode, nil
}

func intPtr(value int) *int {
	return &value
}
