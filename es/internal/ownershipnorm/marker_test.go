package ownershipnorm

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestAlphaCompatibilityModeAcceptsMissingMarker(t *testing.T) {
	result, err := ValidateState(nil, ValidationOptions{RunID: "run-0123456789abcdef"})
	if err != nil {
		t.Fatalf("expected missing marker to remain Alpha-compatible, got %v", err)
	}
	if result.Mode != ValidationModeAlphaCompatibility {
		t.Fatalf("expected alpha mode, got %q", result.Mode)
	}
	if result.MarkerPresent {
		t.Fatal("did not expect missing marker to report present")
	}
	if result.TargetOwnerChecked || result.TargetOwnerVerified {
		t.Fatalf("did not expect target-owner proof on missing marker: %+v", result)
	}
}

func TestAlphaCompatibilityModeRejectsInvalidPresentMarker(t *testing.T) {
	marker := NewNormalizedMarker("run-0123456789abcdef", 123, 456, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
	marker.CompletedAt = "not-a-timestamp"

	if _, err := ValidateState(&marker, ValidationOptions{RunID: marker.RunID}); err == nil {
		t.Fatal("expected invalid present marker to fail closed")
	}
}

func TestValidMarkerWithoutExpectedOwnerReportsTargetOwnerUnverified(t *testing.T) {
	marker := NewNormalizedMarker("run-0123456789abcdef", 123, 456, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))

	result, err := ValidateState(&marker, ValidationOptions{RunID: marker.RunID})
	if err != nil {
		t.Fatalf("expected structurally valid marker without expected owner to validate, got %v", err)
	}
	if !result.MarkerPresent || !result.MarkerValid {
		t.Fatalf("expected valid present marker result, got %+v", result)
	}
	if result.TargetOwnerChecked {
		t.Fatalf("did not expect target owner to be checked, got %+v", result)
	}
	if result.TargetOwnerVerified {
		t.Fatalf("did not expect target owner to be verified, got %+v", result)
	}
}

func TestFutureNonRootRequiredModeBlocksMissingMarker(t *testing.T) {
	expectedUID := 123
	expectedGID := 456
	if _, err := ValidateState(nil, ValidationOptions{
		RunID:         "run-0123456789abcdef",
		ExpectedUID:   &expectedUID,
		ExpectedGID:   &expectedGID,
		RequireMarker: true,
	}); err == nil {
		t.Fatal("expected missing marker to block in non-root-required mode")
	}
}

func TestFutureNonRootRequiredModeBlocksTargetOwnerMismatch(t *testing.T) {
	expectedUID := 123
	expectedGID := 456
	marker := NewNormalizedMarker("run-0123456789abcdef", 999, expectedGID, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))

	result, err := ValidateState(&marker, ValidationOptions{
		RunID:         marker.RunID,
		ExpectedUID:   &expectedUID,
		ExpectedGID:   &expectedGID,
		RequireMarker: true,
	})
	if err == nil {
		t.Fatal("expected target-owner mismatch to block in non-root-required mode")
	}
	if result.Mode != ValidationModeNonRootRequired || !result.TargetOwnerChecked || result.TargetOwnerVerified {
		t.Fatalf("unexpected mismatch result %+v", result)
	}
}

func TestMarkerIdentityAndPath(t *testing.T) {
	if MarkerFileName != "ownership-normalization.json" ||
		SchemaName != "execution-substrate.es.runtime-ownership-normalization" || SchemaVersion != "v2" ||
		MarkerStatus != "normalized" ||
		ValidationModeAlphaCompatibility == ValidationModeNonRootRequired ||
		ValidationModeAlphaCompatibility == "" || ValidationModeNonRootRequired == "" {
		t.Fatalf("unexpected marker identity: %q %q %q %q %q %q", MarkerFileName, SchemaName, SchemaVersion, MarkerStatus, ValidationModeAlphaCompatibility, ValidationModeNonRootRequired)
	}
	const platformDir = "/execution/run/platform"
	if got, want := MarkerPath(platformDir), filepath.Join(platformDir, "ownership-normalization.json"); got != want {
		t.Fatalf("MarkerPath = %q, want %q", got, want)
	}
}

func TestNewNormalizedMarkerNormalizesIdentityAndOwner(t *testing.T) {
	completedAt := time.Date(2026, 4, 25, 14, 0, 0, 500_000_000, time.FixedZone("UTC+2", 2*60*60))
	marker := NewNormalizedMarker("  run-0123456789abcdef  ", 123, 456, WorkloadExited, completedAt)
	if marker.Schema == nil || *marker.Schema != (Schema{Name: SchemaName, Version: SchemaVersion}) || marker.OldSchema != "" ||
		marker.Status != MarkerStatus || marker.WorkloadEnd != WorkloadExited ||
		marker.RunID != "run-0123456789abcdef" ||
		marker.TargetUID == nil || *marker.TargetUID != 123 ||
		marker.TargetGID == nil || *marker.TargetGID != 456 ||
		!slices.Equal(marker.PathsNormalized, []string{"run/platform", "run/work", "run/result"}) ||
		marker.CompletedAt != "2026-04-25T12:00:00Z" {
		t.Fatalf("unexpected marker: %+v", marker)
	}
}

func TestRequiredPathsReturnsIndependentCopy(t *testing.T) {
	want := []string{"run/platform", "run/work", "run/result"}
	got := RequiredPaths()
	if !slices.Equal(got, want) {
		t.Fatalf("RequiredPaths() = %v, want %v", got, want)
	}
	got[0] = "tampered"
	marker := NewNormalizedMarker("run-0123456789abcdef", 123, 456, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
	marker.PathsNormalized[0] = "marker-tampered"
	if again := RequiredPaths(); !slices.Equal(again, want) {
		t.Fatalf("RequiredPaths() changed through alias: %v", again)
	}
}

func TestMarkerJSONCarriesDeclaredFieldNames(t *testing.T) {
	payload, err := json.Marshal(NewNormalizedMarker("run-0123456789abcdef", 123, 456, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z")))
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"schema": map[string]any{"name": SchemaName, "version": SchemaVersion}, "workload_end": "exited", "status": MarkerStatus, "run_id": "run-0123456789abcdef", "target_uid": float64(123), "target_gid": float64(456), "paths_normalized": []any{"run/platform", "run/work", "run/result"}, "completed_at": "2026-04-25T12:00:00Z"}
	if !reflect.DeepEqual(decoded, want) {
		t.Fatalf("marker JSON = %v, want %v", decoded, want)
	}
}

func TestValidateDelegatesToMarkerValidation(t *testing.T) {
	marker := NewNormalizedMarker("run-0123456789abcdef", 123, 456, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
	options := ValidationOptions{RunID: marker.RunID, ExpectedUID: intPtr(123), ExpectedGID: intPtr(456)}
	if err := Validate(marker, options); err != nil {
		t.Fatalf("Validate rejected matching marker: %v", err)
	}
	options.ExpectedUID = intPtr(999)
	if err := Validate(marker, options); err == nil {
		t.Fatal("Validate accepted mismatched target owner")
	}
	marker.CompletedAt = "not-a-timestamp"
	if err := Validate(marker, ValidationOptions{RunID: marker.RunID}); err == nil {
		t.Fatal("Validate accepted malformed marker")
	}
}

func TestValidateStateVerifiesMatchingTargetOwner(t *testing.T) {
	const runID = "run-0123456789abcdef"
	for _, tc := range []struct {
		name          string
		requireMarker bool
		mode          ValidationMode
		uid, gid      int
	}{
		{"alpha compatibility", false, ValidationModeAlphaCompatibility, 123, 456},
		{"non-root required", true, ValidationModeNonRootRequired, 123, 456},
		{"zero owner", true, ValidationModeNonRootRequired, 0, 0},
	} {
		marker := NewNormalizedMarker(runID, tc.uid, tc.gid, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
		result, err := ValidateState(&marker, ValidationOptions{
			RunID: runID, ExpectedUID: intPtr(tc.uid), ExpectedGID: intPtr(tc.gid), RequireMarker: tc.requireMarker,
		})
		if err != nil || result.Mode != tc.mode || !result.MarkerPresent || !result.MarkerValid ||
			!result.TargetOwnerChecked || !result.TargetOwnerVerified {
			t.Fatalf("%s: result=%+v err=%v", tc.name, result, err)
		}
	}
}

func TestValidateStateRejectsTargetOwnerMismatch(t *testing.T) {
	const runID = "run-0123456789abcdef"
	for _, tc := range []struct {
		name      string
		uid, gid  int
		expectUID int
		expectGID int
	}{
		{"UID mismatch", 999, 456, 123, 456},
		{"GID mismatch", 123, 999, 123, 456},
		{"both mismatch", 999, 999, 123, 456},
	} {
		marker := NewNormalizedMarker(runID, tc.uid, tc.gid, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
		result, err := ValidateState(&marker, ValidationOptions{RunID: runID, ExpectedUID: intPtr(tc.expectUID), ExpectedGID: intPtr(tc.expectGID)})
		if err == nil || !result.MarkerPresent || !result.MarkerValid || !result.TargetOwnerChecked || result.TargetOwnerVerified {
			t.Fatalf("%s: result=%+v err=%v", tc.name, result, err)
		}
	}
}

func TestValidateStateRejectsMalformedMarkerStructure(t *testing.T) {
	const runID = "run-0123456789abcdef"
	required := []string{"run/platform", "run/work", "run/result"}
	for _, tc := range []struct {
		name    string
		prepare func(*Marker, *ValidationOptions)
	}{
		{"wrong schema", func(m *Marker, _ *ValidationOptions) { m.Schema.Version = "wrong" }}, {"wrong status", func(m *Marker, _ *ValidationOptions) { m.Status = "wrong" }},
		{"missing run ID", func(m *Marker, o *ValidationOptions) { m.RunID = "  "; o.RunID = "" }},
		{"mismatched run ID", func(m *Marker, _ *ValidationOptions) { m.RunID = "run-other" }},
		{"missing target UID", func(m *Marker, _ *ValidationOptions) { m.TargetUID = nil }}, {"negative target UID", func(m *Marker, _ *ValidationOptions) { m.TargetUID = intPtr(-1) }},
		{"missing target GID", func(m *Marker, _ *ValidationOptions) { m.TargetGID = nil }},
		{"negative target GID", func(m *Marker, _ *ValidationOptions) { m.TargetGID = intPtr(-1) }},
		{"missing completed_at", func(m *Marker, _ *ValidationOptions) { m.CompletedAt = "" }},
		{"invalid completed_at", func(m *Marker, _ *ValidationOptions) { m.CompletedAt = "not-a-timestamp" }},
		{"missing paths", func(m *Marker, _ *ValidationOptions) { m.PathsNormalized = nil }},
		{"blank paths", func(m *Marker, _ *ValidationOptions) { m.PathsNormalized = []string{" ", "\t"} }},
	} {
		marker := NewNormalizedMarker(runID, 123, 456, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
		options := ValidationOptions{RunID: runID}
		tc.prepare(&marker, &options)
		result, err := ValidateState(&marker, options)
		if err == nil || !result.MarkerPresent || result.MarkerValid || result.TargetOwnerVerified {
			t.Fatalf("%s: result=%+v err=%v", tc.name, result, err)
		}
	}
	for i, missing := range required {
		marker := NewNormalizedMarker(runID, 123, 456, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
		marker.PathsNormalized = slices.Delete(slices.Clone(required), i, i+1)
		result, err := ValidateState(&marker, ValidationOptions{RunID: runID})
		if err == nil || result.MarkerValid {
			t.Fatalf("missing %q accepted: %+v", missing, result)
		}
	}
}

func TestValidateStateAcceptsPaddedFieldsAndEmptyRunIDExpectation(t *testing.T) {
	const runID = "run-0123456789abcdef"
	marker := NewNormalizedMarker(runID, 0, 0, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
	marker.Status = "\t" + MarkerStatus + " "
	marker.RunID = " " + runID + " "
	marker.PathsNormalized = []string{"", " ", " run/platform ", "run/work\t", "run/result", "extra/path"}
	result, err := ValidateState(&marker, ValidationOptions{RunID: runID, ExpectedUID: intPtr(0), ExpectedGID: intPtr(0)})
	if err != nil || !result.MarkerValid || !result.TargetOwnerVerified {
		t.Fatalf("whitespace-padded valid marker rejected: result=%+v err=%v", result, err)
	}
	if _, err := ValidateState(&marker, ValidationOptions{}); err != nil {
		t.Fatalf("empty RunID expectation rejected valid marker: %v", err)
	}
}

func TestValidateStateRejectsIncompleteOwnerOptions(t *testing.T) {
	const runID = "run-0123456789abcdef"
	for _, tc := range []struct {
		name    string
		options ValidationOptions
		mode    ValidationMode
	}{
		{"UID without GID", ValidationOptions{RunID: runID, ExpectedUID: intPtr(123)}, ValidationModeAlphaCompatibility},
		{"GID without UID", ValidationOptions{RunID: runID, ExpectedGID: intPtr(456)}, ValidationModeAlphaCompatibility},
		{"non-root without expected owner", ValidationOptions{RunID: runID, RequireMarker: true}, ValidationModeNonRootRequired},
		{"non-root with only UID", ValidationOptions{RunID: runID, ExpectedUID: intPtr(123), RequireMarker: true}, ValidationModeNonRootRequired},
	} {
		marker := NewNormalizedMarker(runID, 123, 456, WorkloadExited, mustTime(t, "2026-04-25T12:00:00Z"))
		result, err := ValidateState(&marker, tc.options)
		if err == nil || result.Mode != tc.mode || !result.MarkerPresent || result.MarkerValid ||
			result.TargetOwnerChecked || result.TargetOwnerVerified {
			t.Fatalf("%s: result=%+v err=%v", tc.name, result, err)
		}
	}
}

func mustTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatalf("parse time %q: %v", value, err)
	}
	return parsed
}
