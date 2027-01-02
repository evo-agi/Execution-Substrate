package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
)

// newDecisionRulesFixture builds a Service with one static-script artifact and
// a record, after change has adjusted the artifact.
func newDecisionRulesFixture(t *testing.T, change func(*preparedArtifactFixture)) *decisionFixture {
	t.Helper()
	artifact, signed := signedStaticScriptFixture(t)
	if change != nil {
		change(&artifact)
	}
	artifact = artifact.resealed(t)
	service, stagingRoot, _ := newAdmissionTestService(t, artifact)
	egs := attachOperationalTrustAuthority(t, service, artifact.trustModel)
	service.admissionPolicyEvaluator = payloadBlindAdmissionPolicy{}
	service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, artifact, signed))
	nomad := &nomadJobLog{}
	service.nomadClient = newMetaRecordingNomadClient(t, nomad, egs)
	request := artifact.prepareRequest()
	request.Mode = ExecutionModeAsync
	egs.reset()
	f := &decisionFixture{
		trustRecheckFixture: &trustRecheckFixture{
			t:           t,
			service:     service,
			egs:         egs,
			nomad:       nomad,
			artifact:    artifact,
			request:     request,
			stagingRoot: stagingRoot,
		},
		body: []byte(" {\"the\":\"exact bytes of the request\"}\r\n"),
	}
	record, err := controlstate.Open(context.Background(), newTestStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = record.Close() })
	f.record = record
	f.service.decisions = record
	f.service.decisionConfig = &controlstate.DecisionConfig{Digest: labeledDigest("c0")}
	f.service.decisionRelease = &controlstate.DecisionRelease{Revision: strings.Repeat("a", 40), Executable: strings.Repeat("e", 64)}
	return f
}

func rawDecisionRulesEntries(t *testing.T, record controlstate.DecisionRecord) [][]byte {
	t.Helper()
	var raw [][]byte
	if err := record.Decisions(context.Background(), 0, func(stored controlstate.StoredDecision) error {
		raw = append(raw, bytes.Clone(stored.Entry))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return raw
}

// The room warnings appear only when the room left is below the warning
// threshold and a multiple of the step, not at other values below it.
func TestDecisionRulesRoomWarningsOnlyOnTheStepBelowTheThreshold(t *testing.T) {
	for _, test := range []struct {
		name string
		room controlstate.DecisionRoom
	}{
		{"record room 99500", controlstate.DecisionRoom{Record: 99_500, Caller: 50_000}},
		{"record room 98800", controlstate.DecisionRoom{Record: 98_800, Caller: 50_000}},
		{"caller room 9500", controlstate.DecisionRoom{Record: 500_000, Caller: 9_500}},
		{"caller room 9800", controlstate.DecisionRoom{Record: 500_000, Caller: 9_800}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newDecisionFixture(t)
			logs := captureLog(t)
			f.service.decisions = roomyRecord{f.record, test.room}
			if _, refusal := f.run(OperationPrepare); refusal != nil {
				t.Fatal(refusal)
			}
			if strings.Contains(logs.String(), "es decision: the record has room for ") {
				t.Fatalf("ES warns about room %+v: %q", test.room, logs.String())
			}
		})
	}
}

// The config digest in an entry is the SHA-256 of the exact bytes of the
// es.json ES loaded.
func TestDecisionRulesConfigDigestIsTheExactFileHash(t *testing.T) {
	cfg := newExecutionRootStartupTestConfig(t, physicalTestTempDir(t), physicalTestTempDir(t))
	document, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	document = append(document, '\n')
	path := filepath.Join(t.TempDir(), "es.json")
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := esconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := decisionConfigOf(loaded)
	want := controlstate.DecisionConfig{Digest: controlstate.DigestText(sha256.Sum256(document))}
	if got == nil || *got != want {
		t.Fatalf("the config digest is %+v, want %+v", got, want)
	}
	if got := decisionConfigOf(esconfig.Config{}); got != nil {
		t.Fatalf("a configuration without a file has the digest %+v", got)
	}
}

// A run on the agent profile records that profile and its owner-bounded
// limits.
func TestDecisionRulesAgentProfileAndLimitsAreRecorded(t *testing.T) {
	run := newAgentRun(t, false)
	record, err := controlstate.Open(context.Background(), newTestStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = record.Close() })
	run.service.decisions = record
	run.submit(t)
	entries := recordedEntries(t, record)
	if len(entries) != 1 {
		t.Fatalf("the record holds %d entries, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Outcome != controlstate.DecisionAdmit || entry.RuntimeProfile != runtimeProfileAgent {
		t.Fatalf("the entry names outcome %q and profile %q", entry.Outcome, entry.RuntimeProfile)
	}
	if entry.Limits == nil || *entry.Limits != (controlstate.DecisionLimits{CPUMHz: 1500, MemoryMB: 2048, TimeoutSeconds: 900}) {
		t.Fatalf("the entry names limits %+v, want the agent maxima", entry.Limits)
	}
	if entry.Artifact == nil {
		t.Fatal("the entry names no artifact")
	}
}

// The limits in an entry are the ones the run gets: the defaults where the
// request asks for nothing, and no timeout_seconds for a run without a time
// limit.
func TestDecisionRulesDefaultProfileLimitsAreRecorded(t *testing.T) {
	for _, test := range []struct {
		name      string
		timeout   int
		resources *ExecutionResources
		want      string
	}{
		{"nothing asked", 0, nil, `{"cpu_mhz":10,"memory_mb":128}`},
		{"limits asked", 7, &ExecutionResources{CPU: 250, MemoryMB: 64}, `{"cpu_mhz":250,"memory_mb":64,"timeout_seconds":7}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newDecisionFixture(t)
			f.request.TimeoutSeconds = test.timeout
			f.request.Resources = test.resources
			if _, refusal := f.run(OperationPrepare); refusal != nil {
				t.Fatal(refusal)
			}
			raw := rawDecisionRulesEntries(t, f.record)
			if len(raw) != 1 {
				t.Fatalf("the record holds %d entries, want 1", len(raw))
			}
			if got := string(fieldValue(t, raw[0], "limits")); got != test.want {
				t.Fatalf("the entry limits are %s, want %s", got, test.want)
			}
		})
	}
}

// A run whose artifact asks for no network records no network access and no
// egress lane.
func TestDecisionRulesNoNetworkRunOmitsNetworkFields(t *testing.T) {
	f := newDecisionRulesFixture(t, func(artifact *preparedArtifactFixture) {
		artifact.evidence.Claims.Admission.Execution.Access.NetworkAccess = false
	})
	runID, refusal := f.run(OperationSubmit)
	if refusal != nil {
		t.Fatalf("submit: %+v", refusal)
	}
	if runID == "" || f.nomad.count() != 1 {
		t.Fatalf("submit made run %q and %d Nomad jobs", runID, f.nomad.count())
	}
	entries := recordedEntries(t, f.record)
	if len(entries) != 1 {
		t.Fatalf("the record holds %d entries, want 1", len(entries))
	}
	if entries[0].Outcome != controlstate.DecisionAdmit {
		t.Fatalf("the entry has outcome %q, want admit", entries[0].Outcome)
	}
	if entries[0].Artifact == nil || entries[0].Artifact.NetworkAccess {
		t.Fatalf("the entry names artifact network access %+v, want false", entries[0].Artifact)
	}
	if entries[0].EgressLane != "" {
		t.Fatalf("the entry names egress lane %q, want none", entries[0].EgressLane)
	}
	raw := rawDecisionRulesEntries(t, f.record)[0]
	if bytes.Contains(raw, []byte(`"network_access"`)) {
		t.Fatalf("the entry names a false network_access: %s", raw)
	}
	if bytes.Contains(raw, []byte(`"egress_lane"`)) {
		t.Fatalf("the entry names an empty egress_lane: %s", raw)
	}
}

// A submit refused at the checks before the run's staging record is refused
// at the execution stage, with the facts known then and no job sent to Nomad.
func TestDecisionRulesExecutionRefusalsAreRecordedAtTheExecutionStage(t *testing.T) {
	t.Run("artifact type", func(t *testing.T) {
		f := newDecisionRulesFixture(t, func(artifact *preparedArtifactFixture) {
			*artifact = artifact.withType(t, "other-type")
		})
		_, refusal := f.run(OperationSubmit)
		assertAdmissionError(t, refusal, http.StatusBadRequest, codeUnsupportedArtifactType)
		if refusal.Message != "only static-script artifacts are supported in this execution slice" {
			t.Fatalf("answer %+v, want the unsupported artifact type message", refusal)
		}
		if f.nomad.count() != 0 {
			t.Fatalf("a refused submit sent Nomad %d jobs", f.nomad.count())
		}
		assertDirectoryEmpty(t, f.stagingRoot)
		want := f.entry(OperationSubmit, knowsLane)
		want.Artifact.Type = "other-type"
		requireEntries(t, f.record, refusedAt(want, "execution", refusal.Status, refusal.Code, refusal.Message))
	})
	t.Run("capabilities", func(t *testing.T) {
		f := newDecisionRulesFixture(t, func(artifact *preparedArtifactFixture) {
			artifact.evidence.Claims.Admission.Execution.Runtime.RequiredCapabilities = []string{"gpu"}
		})
		_, refusal := f.run(OperationSubmit)
		assertAdmissionError(t, refusal, http.StatusBadRequest, codeUnsupportedCapabilities)
		if refusal.Message != "required_capabilities are not supported in this execution slice" {
			t.Fatalf("answer %+v, want the unsupported capabilities message", refusal)
		}
		if f.nomad.count() != 0 {
			t.Fatalf("a refused submit sent Nomad %d jobs", f.nomad.count())
		}
		assertDirectoryEmpty(t, f.stagingRoot)
		want := f.entry(OperationSubmit, knowsLane)
		requireEntries(t, f.record, refusedAt(want, "execution", refusal.Status, refusal.Code, refusal.Message))
	})
}

// An artifact whose evidence blob ES could not read is recorded without an
// evidence digest.
func TestDecisionRulesEvidenceBlobFailureLeavesEvidenceDigestOut(t *testing.T) {
	f := newDecisionFixture(t)
	f.arsFailing("/v1/blobs/"+f.artifact.discovery.Evidence.Digest+":json", http.StatusInternalServerError)
	_, refusal := f.run(OperationPrepare)
	assertAdmissionError(t, refusal, http.StatusServiceUnavailable, codeArtifactEvidenceUnavailable)
	if refusal.Message != "artifact evidence is unavailable" {
		t.Fatalf("answer %+v, want the artifact evidence unavailable message", refusal)
	}
	if f.nomad.count() != 0 {
		t.Fatalf("a refused prepare sent Nomad %d jobs", f.nomad.count())
	}
	want := f.entry(OperationPrepare, knowsTrust)
	requireEntries(t, f.record, refusedAt(want, "artifact", refusal.Status, refusal.Code, refusal.Message))
}

// An EGS trust model whose sequence ES could not store as its trust floor is
// not an accepted answer, so the refusal names no trust.
func TestDecisionRulesTrustFloorFailureRecordsNoTrust(t *testing.T) {
	f := newDecisionFixture(t)
	startFresh(f.service)
	f.service.trustFloor = &faultyTrustFloor{
		stored:   controlstate.Floor{Revision: 0, Epoch: 1},
		raiseErr: errors.New("disk refused the floor"),
	}
	_, refusal := f.run(OperationPrepare)
	assertAdmissionError(t, refusal, http.StatusServiceUnavailable, "trust_model_unavailable")
	if refusal.Message != "trust model is unavailable" {
		t.Fatalf("answer %+v, want the trust model unavailable message", refusal)
	}
	want := f.entry(OperationPrepare, knowsArtifact)
	requireEntries(t, f.record, refusedAt(want, "trust_model", refusal.Status, refusal.Code, refusal.Message))
}
