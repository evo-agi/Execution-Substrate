package ownershipnorm

import (
	"encoding/json"
	"testing"
)

const (
	markerV1Text = `{"schema_version":"execution-substrate.es.runtime-ownership-normalization.v1","status":"normalized",` +
		`"run_id":"run-0123456789abcdef","target_uid":123,"target_gid":456,` +
		`"paths_normalized":["run/platform","run/work","run/result"],"completed_at":"2026-04-25T12:00:00Z"}`
	markerV2Text = `{"schema":{"name":"execution-substrate.es.runtime-ownership-normalization","version":"v2"},"status":"normalized",` +
		`"run_id":"run-0123456789abcdef","target_uid":123,"target_gid":456,` +
		`"paths_normalized":["run/platform","run/work","run/result"],"workload_end":"timed_out","completed_at":"2026-04-25T12:00:00Z"}`
)

func decodeMarker(t *testing.T, text string) Marker {
	t.Helper()
	var marker Marker
	if err := json.Unmarshal([]byte(text), &marker); err != nil {
		t.Fatal(err)
	}
	return marker
}

func TestMarkerIsWrittenInVersion2(t *testing.T) {
	marker := NewNormalizedMarker("run-0123456789abcdef", 123, 456, WorkloadTimedOut, mustTime(t, "2026-04-25T12:00:00Z"))
	data, err := json.Marshal(marker)
	if err != nil || string(data) != markerV2Text {
		t.Fatalf("marker = %s (%v), want %s", data, err, markerV2Text)
	}
}

func TestBothMarkerVersionsAreReadAndOnlyTheirOwnFields(t *testing.T) {
	for _, test := range []struct {
		name string
		text string
		end  WorkloadEnd
	}{
		{"version 1", markerV1Text, WorkloadEndNotRecorded},
		{"version 2", markerV2Text, WorkloadTimedOut},
	} {
		marker := decodeMarker(t, test.text)
		if err := Validate(marker, ValidationOptions{}); err != nil || marker.End() != test.end {
			t.Errorf("%s: end %q, %v, want %q", test.name, marker.End(), err, test.end)
		}
	}
	for name, change := range map[string]func(*Marker){
		"version 1 with an end":            func(m *Marker) { m.Schema, m.OldSchema = nil, oldSchema },
		"version 1 of another format":      func(m *Marker) { m.Schema, m.OldSchema, m.WorkloadEnd = nil, oldSchema+"x", "" },
		"no version":                       func(m *Marker) { m.Schema, m.WorkloadEnd = nil, "" },
		"both versions":                    func(m *Marker) { m.OldSchema = oldSchema },
		"version 2 of another format":      func(m *Marker) { m.Schema = &Schema{Name: "other", Version: "v2"} },
		"an unknown version":               func(m *Marker) { m.Schema = &Schema{Name: SchemaName, Version: "v3"} },
		"version 1 in the new field":       func(m *Marker) { m.Schema = &Schema{Name: SchemaName, Version: "v1"} },
		"version 2 without an end":         func(m *Marker) { m.WorkloadEnd = "" },
		"version 2 with an unknown end":    func(m *Marker) { m.WorkloadEnd = "finished" },
		"version 2 with no recorded end":   func(m *Marker) { m.WorkloadEnd = WorkloadEndNotRecorded },
		"version 2 with a space in an end": func(m *Marker) { m.WorkloadEnd = "exited " },
	} {
		marker := decodeMarker(t, markerV2Text)
		change(&marker)
		if err := Validate(marker, ValidationOptions{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Only a workload that ended by itself is known to have finished its result.
func TestEveryEndButExitedMayLeaveAnIncompleteResult(t *testing.T) {
	for end, want := range map[WorkloadEnd]struct{ incomplete, recorded bool }{
		"exited":        {false, true},
		"killed":        {true, true},
		"timed_out":     {true, true},
		"stopped":       {true, true},
		"identity_lost": {true, true},
		"not_recorded":  {true, false},
		"":              {true, false},
		"finished":      {true, false},
	} {
		if end.ResultMayBeIncomplete() != want.incomplete || end.Recorded() != want.recorded {
			t.Errorf("%q: may be incomplete %t, recorded %t, want %+v", end, end.ResultMayBeIncomplete(), end.Recorded(), want)
		}
	}
}
