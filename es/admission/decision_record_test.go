package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/types"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	egscontract "execution-substrate/egs/contract"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/observability"
)

// These tests run whole :prepare and :submit requests against synthetic
// dependencies and read what ES put into its record of admission decisions
// (.docs/execution_lifecycle/contracts.md, section 5C).

const testTraceID = "0af7651916cd43dd8448eb211c80319c"

// recordedEntry is one entry as a reader of the record sees it.
type recordedEntry struct {
	Schema struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"schema"`
	Sequence     int64  `json:"sequence"`
	Previous     string `json:"previous"`
	Installation struct {
		ID    string `json:"id"`
		Epoch int64  `json:"epoch"`
	} `json:"installation"`
	Time string `json:"time"`
	Salt string `json:"salt"`
	controlstate.Decision
}

// recordedEntries reads the whole record and fails the test when it does not
// verify or an entry has a field the format does not name.
func recordedEntries(t *testing.T, record controlstate.DecisionRecord) []controlstate.Decision {
	t.Helper()
	var entries []controlstate.Decision
	if err := record.Decisions(context.Background(), 0, func(stored controlstate.StoredDecision) error {
		var entry recordedEntry
		decoder := json.NewDecoder(bytes.NewReader(stored.Entry))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&entry); err != nil {
			t.Fatalf("entry %d: %v", stored.Sequence, err)
		}
		entries = append(entries, entry.Decision)
		return nil
	}); err != nil {
		t.Fatalf("read the record: %v", err)
	}
	return entries
}

func requireEntries(t *testing.T, record controlstate.DecisionRecord, want ...controlstate.Decision) {
	t.Helper()
	got := recordedEntries(t, record)
	if reflect.DeepEqual(got, want) {
		return
	}
	text := func(entries []controlstate.Decision) string {
		var lines strings.Builder
		for _, entry := range entries {
			encoded, err := json.Marshal(entry)
			if err != nil {
				t.Fatal(err)
			}
			lines.WriteString("\n  " + string(encoded))
		}
		return lines.String()
	}
	t.Fatalf("the record holds:%s\nwant:%s", text(got), text(want))
}

// decisionFixture is the trust recheck fixture (one static-script artifact
// with one mount) whose Service writes to a record.
type decisionFixture struct {
	*trustRecheckFixture
	record controlstate.Database
	body   []byte
}

func newDecisionFixture(t *testing.T) *decisionFixture {
	t.Helper()
	return newDecisionFixtureOf(t, newTrustRecheckFixture(t))
}

func newDecisionFixtureOf(t *testing.T, fixture *trustRecheckFixture) *decisionFixture {
	t.Helper()
	f := &decisionFixture{trustRecheckFixture: fixture, body: []byte(" {\"the\":\"exact bytes of the request\"}\r\n")}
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

// context is what the ES API hands admission for one request.
func (f *decisionFixture) context() context.Context {
	return WithRequestBody(observability.WithTraceContext(testCallerContext(), observability.TraceContext{TraceID: testTraceID, RequestID: "1112131415161718"}), f.body)
}

func (f *decisionFixture) run(operation string) (runID string, refusal *Error) {
	f.t.Helper()
	request := f.request
	if operation == OperationPrepare {
		if request.Mode == ExecutionModeAsync {
			request.Mode = ""
		}
		_, refusal = f.service.Prepare(f.context(), request)
		return "", refusal
	}
	result, refusal := f.service.Submit(f.context(), request)
	return result.RunID, refusal
}

// How far ES got with a request, by what the entry then names.
const (
	knowsRequest = iota
	knowsArtifact
	knowsTrust
	knowsEvidence
	knowsPublisher
	knowsMounts
	knowsProfile
	knowsLane
	knowsMountEvidence
	knowsMountPublisher
)

// entry is the entry of a request that ES got as far as known with. It is an
// admit; refusedAt makes it a refusal.
func (f *decisionFixture) entry(operation string, known int) controlstate.Decision {
	f.t.Helper()
	lists, err := trustListsDigest(f.artifact.trustModel)
	if err != nil {
		f.t.Fatal(err)
	}
	named := func(fixture preparedArtifactFixture, evidence, publisher bool) controlstate.DecisionArtifact {
		artifact := controlstate.DecisionArtifact{Digest: fixture.discovery.Artifact.ArtifactDigest}
		if evidence {
			artifact.EvidenceDigest = fixture.discovery.Evidence.Digest
		}
		if publisher {
			artifact.Type = "static-script"
			artifact.Publisher = "spiffe://execution.internal/operator/local"
			artifact.SignerKeyID = "ags-artifact-signer"
			artifact.NetworkAccess = true
		}
		return artifact
	}
	entry := controlstate.Decision{
		Operation: operation,
		Outcome:   controlstate.DecisionAdmit,
		Caller:    testGrantCaller,
		Request:   controlstate.DecisionRequest{Digest: controlstate.DigestText(sha256.Sum256(f.body)), TraceID: testTraceID},
		Config:    f.service.decisionConfig,
		Release:   f.service.decisionRelease,
	}
	if known >= knowsArtifact {
		artifact := named(f.artifact, known >= knowsEvidence, known >= knowsPublisher)
		entry.Artifact = &artifact
	}
	if known >= knowsTrust {
		entry.Trust = &controlstate.DecisionTrust{Sequence: 1, ListsDigest: controlstate.DigestText(lists)}
	}
	if known >= knowsMounts {
		for _, mount := range f.request.Invocation.Mounts {
			entry.Mounts = append(entry.Mounts, controlstate.DecisionMount{
				DecisionArtifact: named(f.mount, known >= knowsMountEvidence, known >= knowsMountPublisher),
				TargetPath:       mount.TargetPath,
			})
		}
	}
	if known >= knowsProfile {
		// What a run gets whose request names no limits.
		entry.RuntimeProfile = runtimeProfileDefaultStaticScript
		entry.Limits = &controlstate.DecisionLimits{CPUMHz: 10, MemoryMB: 128}
	}
	if known >= knowsLane {
		entry.EgressLane = "unrestricted"
	}
	return entry
}

func refusedAt(entry controlstate.Decision, stage string, status int, code, message string) controlstate.Decision {
	entry.Outcome = controlstate.DecisionRefuse
	entry.Stage = stage
	entry.Answer = &controlstate.DecisionAnswer{Status: status, Code: code, Message: message}
	return entry
}

// arsFailing answers status for every ARS request whose path is path and
// passes the others on.
func (f *decisionFixture) arsFailing(path string, status int) {
	next := f.service.arsClient.client.Transport
	f.service.arsClient.client.Transport = resolvedPlanRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == path {
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: http.NoBody, Request: request}, nil
		}
		return next.RoundTrip(request)
	})
}

func (f *decisionFixture) onNomad(path string, then func(*http.Request, http.RoundTripper) (*http.Response, error)) {
	next := f.service.nomadClient.client.Transport
	f.service.nomadClient.client.Transport = resolvedPlanRoundTripper(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == path {
			return then(request, next)
		}
		return next.RoundTrip(request)
	})
}

type denyingAdmissionPolicy struct{ payloadBlindAdmissionPolicy }

func (denyingAdmissionPolicy) Evaluate(context.Context, AdmissionPolicyContext) AdmissionPolicyDecision {
	return DenyAdmissionPolicyDecision("test_policy", "test_policy_denied", "denied by the test policy")
}

// Every refusal gets one entry that names the stage ES stopped at, the exact
// answer, and what ES had established by then, no more and no less. None makes
// a run record.
func TestEveryRefusalIsRecordedWithWhatESKnewWhenItStopped(t *testing.T) {
	both := []string{OperationPrepare, OperationSubmit}
	submit := []string{OperationSubmit}
	otherKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		operations []string
		change     func(*decisionFixture)
		known      int
		stage      string
		status     int
		code       string
		message    string
	}{
		{"a malformed request", both, func(f *decisionFixture) { f.request.Invocation.ArtifactDigest = "sha256:short" },
			knowsRequest, "request", http.StatusBadRequest, codeInvalidRequest, "invocation.artifact_digest must be a labeled sha256 digest"},
		{"a submit in another mode", submit, func(f *decisionFixture) { f.request.Mode = ExecutionModeSync },
			knowsRequest, "request", http.StatusBadRequest, codeUnsupportedExecutionMode, "only async submission is supported in this execution slice"},
		{"no execution runtime", submit, func(f *decisionFixture) { f.service.nomadClient = nil },
			knowsRequest, "runtime", http.StatusServiceUnavailable, codeExecutionRuntimeUnavailable, "execution runtime is unavailable"},
		{"no trust model from EGS", both, func(f *decisionFixture) { f.egs.failing(true) },
			knowsArtifact, "trust_model", http.StatusServiceUnavailable, "trust_model_unavailable", "trust model is unavailable"},
		{"a trust model EGS did not sign", both, func(f *decisionFixture) { f.egs.forging(true) },
			knowsArtifact, "trust_model", http.StatusServiceUnavailable, "trust_model_unavailable", "trust model is unavailable"},
		{"an artifact ARS does not serve", both, func(f *decisionFixture) {
			f.arsFailing("/v1/artifacts/"+f.artifact.discovery.Artifact.ArtifactDigest+"/discovery", http.StatusInternalServerError)
		}, knowsTrust, "artifact", http.StatusServiceUnavailable, codeArtifactEvidenceUnavailable, "artifact evidence is unavailable"},
		{"evidence with another key's signature", both, func(f *decisionFixture) {
			f.service.provenanceVerifier = &ed25519Verifier{algorithm: "ed25519", keyID: f.artifact.keyID, publicKey: otherKey}
		}, knowsEvidence, "artifact", http.StatusForbidden, codeArtifactEvidenceInvalid, "artifact evidence signature verification failed"},
		{"an artifact EGS revoked", both, func(f *decisionFixture) {
			f.artifact.trustModel = f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
				trust.ArtifactPolicy.RevokedArtifacts = []string{f.artifact.discovery.Artifact.ArtifactDigest}
			})
			f.serveFirst()
		}, knowsPublisher, "artifact", http.StatusForbidden, codeArtifactRevoked, "artifact is revoked by the TrustModel"},
		{"an environment key the artifact does not declare", both, func(f *decisionFixture) {
			f.request.Invocation.Env = map[string]string{"CALLER_CHOSEN": "x"}
		}, knowsPublisher, "artifact", http.StatusBadRequest, codeInvalidRequest, "environment key is not allowed by the runtime interface"},
		{"a mount target the artifact does not declare", both, func(f *decisionFixture) {
			f.request.Invocation.Mounts[0].TargetPath = "/execution/mounts/caller-chosen"
		}, knowsPublisher, "artifact", http.StatusBadRequest, codeInvalidRequest, "mount target_path is not declared by the runtime interface"},
		{"no workload vault configuration", both, func(f *decisionFixture) {
			f.arsFailing("/v1/blobs/"+testWorkloadZoneVaultConfigDigest+":json", http.StatusInternalServerError)
		}, knowsMounts, "workload_vault", http.StatusServiceUnavailable, codeWorkloadZoneVaultUnavailable, "artifact registry workload-zone vault blob is unavailable"},
		{"an unknown runtime profile", both, func(f *decisionFixture) {
			f.request.Invocation.Annotations = map[string]string{runtimeProfileAnnotationKey: "caller-chosen/v1"}
		}, knowsMounts, "network_grant", http.StatusBadRequest, codeUnsupportedRuntimeProfile, "unsupported runtime profile"},
		{"no network grant", both, func(f *decisionFixture) { f.service.cfg.AdmissionPolicy = nil },
			knowsProfile, "network_grant", http.StatusForbidden, codeNetworkAccessNotGranted, "network access not granted by admission policy"},
		{"a payload the content policy denies", both, func(f *decisionFixture) { f.service.admissionPolicyEvaluator = denyingAdmissionPolicy{} },
			knowsLane, "content_policy", http.StatusForbidden, "test_policy_denied", "denied by the test policy"},
		{"a payload ARS does not serve", submit, func(f *decisionFixture) { f.arsFailing(f.payloadPath(), http.StatusInternalServerError) },
			knowsLane, "execution", http.StatusServiceUnavailable, codePayloadUnavailable, "artifact payload read returned status 500"},
		{"a mount artifact ARS does not serve", submit, func(f *decisionFixture) {
			f.arsFailing("/v1/artifacts/"+f.mount.discovery.Artifact.ArtifactDigest+"/discovery", http.StatusInternalServerError)
		}, knowsLane, "mounts", http.StatusServiceUnavailable, codeArtifactEvidenceUnavailable, "artifact evidence is unavailable"},
		{"a mount payload ARS does not serve", submit, func(f *decisionFixture) { f.arsFailing(f.mountPayloadPath(), http.StatusInternalServerError) },
			knowsMountPublisher, "mounts", http.StatusServiceUnavailable, codePayloadUnavailable, "artifact payload read returned status 500"},
		{"a staging folder ES cannot use", submit, func(f *decisionFixture) {
			f.service.cfg.Execution.StagingRootDir = filepath.Join(f.stagingRoot, "missing")
		}, knowsMountPublisher, "execution", http.StatusInternalServerError, codeSubmissionFailed, "derive execution platform state owner failed"},
		{"a Nomad that does not know ES's token", submit, func(f *decisionFixture) {
			f.onNomad("/v1/acl/token/self", func(request *http.Request, _ http.RoundTripper) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Body: http.NoBody, Request: request}, nil
			})
		}, knowsMountPublisher, "nomad_access", http.StatusServiceUnavailable, codeExecutionRuntimeUnavailable, nomadAccessControlCheckFailedMessage},
	} {
		for _, operation := range test.operations {
			t.Run(test.name+"/"+operation, func(t *testing.T) {
				f := newRunRecordFixture(t)
				test.change(f.decisionFixture)
				runID, refusal := f.run(operation)
				if refusal == nil || refusal.Status != test.status || refusal.Code != test.code || !strings.HasPrefix(refusal.Message, test.message) {
					t.Fatalf("answer %+v, want %d %s %q", refusal, test.status, test.code, test.message)
				}
				requireEntries(t, f.record, refusedAt(f.entry(operation, test.known), test.stage, test.status, test.code, test.message))
				if runID != "" || f.nomad.count() != 0 {
					t.Fatalf("a refused %s made run %q and %d Nomad jobs", operation, runID, f.nomad.count())
				}
				f.requireNoRunRecord()
				assertDirectoryEmpty(t, f.stagingRoot)
			})
		}
	}
}

// serveFirst makes EGS serve the fixture's changed trust lists from the start,
// under the first sequence.
func (f *decisionFixture) serveFirst() {
	f.egs.serveAt(f.artifact.trustModel, 1)
	startFresh(f.service)
}

func TestAnAdmitIsRecordedWithEverythingItRestsOn(t *testing.T) {
	t.Run("prepare", func(t *testing.T) {
		f := newDecisionFixture(t)
		if _, refusal := f.run(OperationPrepare); refusal != nil {
			t.Fatal(refusal)
		}
		// :prepare names the mounts and reads none of their artifacts, and it
		// admits no run.
		requireEntries(t, f.record, f.entry(OperationPrepare, knowsLane))
	})
	t.Run("submit", func(t *testing.T) {
		f := newDecisionFixture(t)
		runID, refusal := f.run(OperationSubmit)
		if refusal != nil || runID == "" || f.nomad.count() != 1 {
			t.Fatalf("submit: run %q, %+v, %d Nomad jobs", runID, refusal, f.nomad.count())
		}
		want := f.entry(OperationSubmit, knowsMountPublisher)
		want.Run = &controlstate.DecisionRun{ID: runID}
		requireEntries(t, f.record, want)
	})
}

// Every mount of the request is named in its place, also one that ES never came
// to, and the evidence of each is recorded with that mount and no other.
func TestEachMountIsRecordedInItsPlace(t *testing.T) {
	targets := []string{"/execution/mounts/c", "/execution/mounts/a", "/execution/mounts/b"}
	for failing := range len(targets) + 1 {
		f := newDecisionFixtureOf(t, newTrustRecheckFixtureWithMountArtifacts(t, len(targets), targets...))
		if failing < len(targets) {
			f.arsFailing("/v1/blobs/"+f.mounts[failing].discovery.Payload.Digest+":bytes", http.StatusInternalServerError)
		}
		runID, refusal := f.run(OperationSubmit)
		want := f.entry(OperationSubmit, knowsLane)
		for index, target := range targets {
			// ES has read the evidence of the mount whose payload it did not get.
			known := knowsMountPublisher
			if index > failing {
				known = knowsLane
			}
			f.mount = f.mounts[index]
			want.Mounts[index] = f.entry(OperationSubmit, known).Mounts[index]
			if want.Mounts[index].TargetPath != target {
				t.Fatalf("control: mount %d is at %q, want %q", index, want.Mounts[index].TargetPath, target)
			}
		}
		if failing < len(targets) {
			assertAdmissionError(t, refusal, http.StatusServiceUnavailable, codePayloadUnavailable)
			want = refusedAt(want, "mounts", refusal.Status, refusal.Code, refusal.Message)
		} else if refusal != nil {
			t.Fatal(refusal)
		} else {
			want.Run = &controlstate.DecisionRun{ID: runID}
		}
		requireEntries(t, f.record, want)
	}
}

// The limits in an entry are the ones that Nomad gets with the job, whether the
// request names them or not. A run without a time limit has no timeout_seconds.
func TestAnEntryNamesTheLimitsThatTheJobGets(t *testing.T) {
	for _, test := range []struct {
		name      string
		agent     bool
		timeout   int
		resources *ExecutionResources
		want      string
	}{
		{"none asked for", false, 0, nil, `{"cpu_mhz":10,"memory_mb":128}`},
		{"all asked for", false, 7, &ExecutionResources{CPU: 250, MemoryMB: 64}, `{"cpu_mhz":250,"memory_mb":64,"timeout_seconds":7}`},
		{"the owner's maxima", true, 0, nil, `{"cpu_mhz":1500,"memory_mb":2048,"timeout_seconds":900}`},
		{"less than the owner's maxima", true, 7, &ExecutionResources{CPU: 250, MemoryMB: 64}, `{"cpu_mhz":250,"memory_mb":64,"timeout_seconds":7}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			run := newAgentRun(t, false)
			if !test.agent {
				run.request.Invocation.Annotations = nil
			}
			run.request.TimeoutSeconds, run.request.Resources = test.timeout, test.resources
			record, err := controlstate.Open(context.Background(), newTestStateDir(t))
			if err != nil {
				t.Fatal(err)
			}
			defer record.Close()
			run.service.decisions = record
			if _, refusal := run.service.Prepare(testCallerContext(), run.request); refusal != nil {
				t.Fatal(refusal)
			}
			run.submit(t)
			var job struct {
				Job struct {
					TaskGroups []struct {
						Tasks []struct {
							Config    struct{ Args []string }
							Resources struct{ CPU, MemoryMB int }
						}
					}
				}
			}
			if err := json.Unmarshal(run.submitted[0], &job); err != nil {
				t.Fatal(err)
			}
			task := job.Job.TaskGroups[0].Tasks[0]
			at := slices.Index(task.Config.Args, "--timeout-seconds") + 1
			if at == 0 {
				t.Fatalf("the job has no time limit argument: %q", task.Config.Args)
			}
			got := fmt.Sprintf(`{"cpu_mhz":%d,"memory_mb":%d,"timeout_seconds":%s}`, task.Resources.CPU, task.Resources.MemoryMB, task.Config.Args[at])
			if got = strings.Replace(got, `,"timeout_seconds":0}`, "}", 1); got != test.want {
				t.Fatalf("the job gets %s, want %s", got, test.want)
			}
			entries := 0
			if err := record.Decisions(context.Background(), 0, func(stored controlstate.StoredDecision) error {
				entries++
				if got := string(fieldValue(t, stored.Entry, "limits")); got != test.want {
					t.Errorf("entry %d has the limits %s, want %s", stored.Sequence, got, test.want)
				}
				// The run asks for no network.
				if bytes.Contains(stored.Entry, []byte("egress_lane")) {
					t.Errorf("entry %d names an egress lane: %s", stored.Sequence, stored.Entry)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if entries != 2 {
				t.Fatalf("the record holds %d entries, want one of each request", entries)
			}
		})
	}
}

// A run that ES admitted and then did not start gets a second entry with its
// run ID. It is a refusal while ES knows that Nomad has no job, and unknown
// when ES tried to send Nomad the job and Nomad did not confirm it.
func TestWhatStopsAnAdmittedRunIsRecordedAfterItsAdmit(t *testing.T) {
	admitted := func(t *testing.T, f *decisionFixture) (controlstate.Decision, controlstate.Decision) {
		t.Helper()
		entries := recordedEntries(t, f.record)
		if len(entries) != 2 || entries[0].Run == nil || entries[0].Run.ID == "" {
			t.Fatalf("the record holds %+v, want an admit and what stopped the run", entries)
		}
		admit := f.entry(OperationSubmit, knowsMountPublisher)
		admit.Run = entries[0].Run
		return admit, admit
	}
	t.Run("staging", func(t *testing.T) {
		f := newDecisionFixture(t)
		// The staging folder disappears after ES has checked everything else.
		f.onNomad("/v1/acl/token/self", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
			if err := os.Remove(f.stagingRoot); err != nil {
				t.Error(err)
			}
			return next.RoundTrip(request)
		})
		_, refusal := f.run(OperationSubmit)
		assertAdmissionError(t, refusal, http.StatusInternalServerError, codeSubmissionFailed)
		admit, after := admitted(t, f)
		requireEntries(t, f.record, admit, refusedAt(after, "staging", refusal.Status, refusal.Code, refusal.Message))
	})
	t.Run("trust recheck", func(t *testing.T) {
		f := newDecisionFixture(t)
		revoked := f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
			trust.ArtifactPolicy.RevokedArtifacts = []string{f.artifact.discovery.Artifact.ArtifactDigest}
		})
		f.onNomad("/v1/acl/token/self", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
			f.egs.serve(revoked)
			return next.RoundTrip(request)
		})
		_, refusal := f.run(OperationSubmit)
		assertAdmissionError(t, refusal, http.StatusForbidden, codeArtifactRevoked)
		admit, after := admitted(t, f)
		lists, err := trustListsDigest(revoked)
		if err != nil {
			t.Fatal(err)
		}
		// The second entry names the trust that stopped the run.
		after.Trust = &controlstate.DecisionTrust{Sequence: 2, ListsDigest: controlstate.DigestText(lists)}
		requireEntries(t, f.record, admit, refusedAt(after, "trust_recheck", refusal.Status, refusal.Code, refusal.Message))
	})
	t.Run("trust recheck without an answer", func(t *testing.T) {
		f := newDecisionFixture(t)
		f.onNomad("/v1/acl/token/self", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
			f.egs.failing(true)
			return next.RoundTrip(request)
		})
		_, refusal := f.run(OperationSubmit)
		assertAdmissionError(t, refusal, http.StatusServiceUnavailable, "trust_model_unavailable")
		admit, after := admitted(t, f)
		// ES accepted no trust for this check, so the entry names none.
		after.Trust = nil
		requireEntries(t, f.record, admit, refusedAt(after, "trust_recheck", refusal.Status, refusal.Code, refusal.Message))
	})
	// The admit is on the disk, and then the Submit has ended: its caller has
	// left, or its time is over because the disk was slow. ES starts no run.
	for name, ended := range map[string]struct {
		cause   error
		message string
	}{
		"the caller leaves": {context.Canceled, "the request ended before ES sent the run to Nomad, so no run was started: submit again"},
		"the time is over":  {context.DeadlineExceeded, "ES ran out of time before it sent the run to Nomad, so no run was started: submit again, with fewer files in the mounts if this repeats"},
	} {
		for _, mounts := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s/%d mounts", name, mounts), func(t *testing.T) {
				f := newDecisionFixture(t)
				ctx, end := context.WithCancelCause(f.context())
				f.service.decisions = scriptedRecord{f.record, func(context.Context, controlstate.Decision) error {
					end(ended.cause)
					return nil
				}}
				request := f.request
				request.Invocation.Mounts = request.Invocation.Mounts[:mounts]
				_, refusal := f.service.Submit(ctx, request)
				if refusal == nil || refusal.Status != http.StatusInternalServerError || refusal.Code != codeSubmissionFailed || refusal.Message != ended.message {
					t.Fatalf("ES answered %+v", refusal)
				}
				if f.nomad.count() != 0 {
					t.Error("ES sent Nomad the job of a Submit that had ended")
				}
				admit, after := admitted(t, f)
				if mounts == 0 {
					admit.Mounts, after.Mounts = nil, nil
				}
				requireEntries(t, f.record, admit, refusedAt(after, "staging", refusal.Status, refusal.Code, refusal.Message))
			})
		}
		// The disk is slow later, when ES stores the newer trust floor that
		// its second trust read brought.
		t.Run(name+"/trust floor", func(t *testing.T) {
			f := newDecisionFixture(t)
			attachTrustFloor(t, f.service, newTestStateDir(t))
			newer := f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
				trust.ArtifactPolicy.RevokedArtifacts = []string{labeledDigest("99")}
			})
			f.onNomad("/v1/acl/token/self", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
				f.egs.serve(newer)
				return next.RoundTrip(request)
			})
			ctx, end := context.WithCancelCause(f.context())
			f.service.trustFloor = slowTrustFloor{f.service.trustFloor, func(sequence int64) {
				if sequence == 2 {
					end(ended.cause)
				}
			}}
			_, refusal := f.service.Submit(ctx, f.request)
			if refusal == nil || refusal.Status != http.StatusInternalServerError || refusal.Code != codeSubmissionFailed || refusal.Message != ended.message {
				t.Fatalf("ES answered %+v", refusal)
			}
			if f.nomad.count() != 0 {
				t.Error("ES sent Nomad the job of a Submit that had ended")
			}
			admit, after := admitted(t, f)
			lists, err := trustListsDigest(newer)
			if err != nil {
				t.Fatal(err)
			}
			after.Trust = &controlstate.DecisionTrust{Sequence: 2, ListsDigest: controlstate.DigestText(lists)}
			requireEntries(t, f.record, admit, refusedAt(after, "trust_recheck", refusal.Status, refusal.Code, refusal.Message))
		})
	}
	for name, answer := range map[string]func() (*http.Response, error){
		"nomad breaks the connection": func() (*http.Response, error) { return nil, errors.New("the connection broke") },
		"nomad cannot be reached": func() (*http.Response, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		},
		"nomad refuses the job": func() (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("Permission denied"))}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDecisionFixture(t)
			f.onNomad("/v1/jobs", func(*http.Request, http.RoundTripper) (*http.Response, error) { return answer() })
			_, refusal := f.run(OperationSubmit)
			assertAdmissionError(t, refusal, http.StatusServiceUnavailable, codeSubmissionFailed)
			admit, after := admitted(t, f)
			after = refusedAt(after, "nomad_register", refusal.Status, refusal.Code, refusal.Message)
			after.Outcome = controlstate.DecisionUnknown
			requireEntries(t, f.record, admit, after)
		})
	}
}

// A Submit can also end before its admit. The record then holds one refusal,
// at the step that it ended in, with the answer that ES gives: when the time is
// over, that is the answer of a step that could not finish in it.
func TestASubmitThatEndsBeforeItsAdmitIsRecordedAsRefused(t *testing.T) {
	const left = "the request ended before ES sent the run to Nomad, so no run was started: submit again"
	const late = "ES ran out of time before it sent the run to Nomad, so no run was started: submit again, with fewer files in the mounts if this repeats"
	for _, test := range []struct {
		name    string
		cause   error
		inNomad bool
		status  int
		code    string
		message string
	}{
		{"the caller leaves before ES judges the request", context.Canceled, false, http.StatusInternalServerError, codeSubmissionFailed, left},
		{"the time is over before ES judges the request", context.DeadlineExceeded, false, http.StatusInternalServerError, codeSubmissionFailed, late},
		{"the caller leaves while ES asks Nomad", context.Canceled, true, http.StatusInternalServerError, codeSubmissionFailed, left},
		{"the time is over while ES asks Nomad", context.DeadlineExceeded, true, http.StatusServiceUnavailable, codeExecutionRuntimeUnavailable, "execution runtime is unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRunRecordFixture(t)
			ctx, end := context.WithCancelCause(f.context())
			defer end(nil)
			known, stage := knowsRequest, "request"
			if test.inNomad {
				known, stage = knowsMountPublisher, "nomad_access"
				f.onNomad("/v1/acl/token/self", func(*http.Request, http.RoundTripper) (*http.Response, error) {
					end(test.cause)
					return nil, test.cause
				})
			} else {
				end(test.cause)
			}
			_, refusal := f.service.Submit(ctx, f.request)
			if refusal == nil || refusal.Status != test.status || refusal.Code != test.code || refusal.Message != test.message {
				t.Fatalf("ES answered %+v, want %d %s %q", refusal, test.status, test.code, test.message)
			}
			if f.nomad.count() != 0 {
				t.Error("ES sent Nomad the job of a Submit that had ended")
			}
			f.requireNoRunRecord()
			requireEntries(t, f.record, refusedAt(f.entry(OperationSubmit, known), stage, test.status, test.code, test.message))
			assertDirectoryEmpty(t, f.stagingRoot)
		})
	}
}

// slowTrustFloor is a trust floor on a disk that takes its time: stored runs
// after each new floor is stored and before ES goes on.
type slowTrustFloor struct {
	controlstate.Store
	stored func(sequence int64)
}

func (s slowTrustFloor) RaiseFloor(ctx context.Context, name controlstate.FloorName, revision, value int64, digest [32]byte) (controlstate.Floor, error) {
	floor, err := s.Store.RaiseFloor(ctx, name, revision, value, digest)
	s.stored(value)
	return floor, err
}

// scriptedRecord lets a test look at each entry before it is stored, or stop
// it from being stored.
type scriptedRecord struct {
	controlstate.DecisionRecord
	before func(context.Context, controlstate.Decision) error
}

func (r scriptedRecord) AppendDecision(ctx context.Context, decision controlstate.Decision) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
	if err := r.before(ctx, decision); err != nil {
		return controlstate.StoredDecision{}, controlstate.DecisionRoom{}, err
	}
	return r.DecisionRecord.AppendDecision(ctx, decision)
}

func TestTheAdmitIsStoredBeforeESDoesAnythingForTheRun(t *testing.T) {
	f := newDecisionFixture(t)
	f.service.decisions = scriptedRecord{f.record, func(_ context.Context, entry controlstate.Decision) error {
		if entry.Outcome != controlstate.DecisionAdmit {
			t.Errorf("an entry with the outcome %q", entry.Outcome)
		}
		assertDirectoryEmpty(t, f.stagingRoot)
		if f.nomad.count() != 0 {
			t.Error("the job reached Nomad before the record held its admit")
		}
		return nil
	}}
	stored := 0
	f.onNomad("/v1/jobs", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
		stored = len(recordedEntries(t, f.record))
		return next.RoundTrip(request)
	})
	if _, refusal := f.run(OperationSubmit); refusal != nil {
		t.Fatal(refusal)
	}
	if stored != 1 || f.nomad.count() != 1 {
		t.Fatalf("the record held %d entries when the job reached Nomad, want 1; Nomad got %d jobs", stored, f.nomad.count())
	}
}

// Without a record there is no admission: an admit or refusal that cannot be
// stored is answered with the one refusal that says so, and nothing is staged
// or sent to Nomad. ES's log says why; the answer does not.
func TestWithoutARecordESAdmitsNothing(t *testing.T) {
	const why = "the disk is made of cheese"
	for _, operation := range []string{OperationPrepare, OperationSubmit} {
		for name, change := range map[string]func(*decisionFixture){
			"an admit":  func(*decisionFixture) {},
			"a refusal": func(f *decisionFixture) { f.service.cfg.AdmissionPolicy = nil },
		} {
			t.Run(operation+"/"+name, func(t *testing.T) {
				logs := captureLog(t)
				f := newDecisionFixture(t)
				change(f)
				writes := 0
				f.service.decisions = scriptedRecord{f.record, func(context.Context, controlstate.Decision) error {
					writes++
					return errors.New(why)
				}}
				runID, refusal := f.run(operation)
				want := Error{Status: http.StatusServiceUnavailable, Code: "decision_record_unavailable",
					Message: "ES could not record its decision, so it admitted nothing: send the request again, and tell the operator if this repeats"}
				if refusal == nil || *refusal != want || runID != "" {
					t.Fatalf("answer %+v with run %q, want %+v", refusal, runID, want)
				}
				if writes != 1 || f.nomad.count() != 0 {
					t.Fatalf("ES tried %d writes, want 1, and Nomad got %d jobs", writes, f.nomad.count())
				}
				assertDirectoryEmpty(t, f.stagingRoot)
				requireEntries(t, f.record)
				outcome := map[string]string{"an admit": "admit", "a refusal": "refuse"}[name]
				requireLogLine(t, logs.String(), "es decision: ES could not record a decision ("+operation+", "+outcome+", trace "+testTraceID+"): "+why)
			})
		}
	}
}

// After the admit the answer about the run says more than that the record has
// no second entry, so it stays.
func TestAnAdmittedRunKeepsItsAnswerWhenTheRecordFailsLater(t *testing.T) {
	f := newDecisionFixture(t)
	logs := captureLog(t)
	f.service.decisions = scriptedRecord{f.record, func(_ context.Context, entry controlstate.Decision) error {
		if entry.Outcome != controlstate.DecisionAdmit {
			return errors.New("no room")
		}
		return nil
	}}
	f.onNomad("/v1/jobs", func(*http.Request, http.RoundTripper) (*http.Response, error) {
		return nil, errors.New("the connection broke")
	})
	_, refusal := f.run(OperationSubmit)
	assertAdmissionError(t, refusal, http.StatusServiceUnavailable, codeSubmissionFailed)
	if entries := recordedEntries(t, f.record); len(entries) != 1 || entries[0].Outcome != controlstate.DecisionAdmit {
		t.Fatalf("the record holds %+v, want the admit only", entries)
	}
	requireLogLine(t, logs.String(), "es decision: ES could not record a decision (submit, unknown, trace "+testTraceID+"): no room")
}

// requireLogLine wants line in the log once, as a whole line: the operator
// finds it by how it starts.
func requireLogLine(t *testing.T, logs, line string) {
	t.Helper()
	found := 0
	for got := range strings.Lines(logs) {
		if got == line+"\n" {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("log %q, want the line %q once", logs, line)
	}
}

// A caller that has left does not keep its request out of the record.
func TestARequestWhoseCallerLeftIsStillRecorded(t *testing.T) {
	f := newDecisionFixture(t)
	ctx, leave := context.WithCancel(f.context())
	f.onNomad("/v1/acl/token/self", func(request *http.Request, next http.RoundTripper) (*http.Response, error) {
		leave()
		return nil, request.Context().Err()
	})
	_, refusal := f.service.Submit(ctx, f.request)
	if refusal == nil || ctx.Err() == nil {
		t.Fatalf("control: the caller must have left before the answer %+v", refusal)
	}
	requireEntries(t, f.record, refusedAt(f.entry(OperationSubmit, knowsMountPublisher), "nomad_access", refusal.Status, refusal.Code, refusal.Message))
}

// ES says in its log which entry it stored, with the entry's hash, so that a
// log kept elsewhere can show that the record was changed or cut later.
func TestTheLogNamesEachEntryAndItsHash(t *testing.T) {
	f := newDecisionFixture(t)
	logs := captureLog(t)
	if _, refusal := f.run(OperationPrepare); refusal != nil {
		t.Fatal(refusal)
	}
	f.service.cfg.AdmissionPolicy = nil
	if _, refusal := f.run(OperationSubmit); refusal == nil {
		t.Fatal("control: the submit must be refused")
	}
	var want strings.Builder
	outcomes := []string{"prepare, admit", "submit, refuse"}
	if err := f.record.Decisions(context.Background(), 0, func(stored controlstate.StoredDecision) error {
		sum := sha256.Sum256(stored.Entry)
		fmt.Fprintf(&want, "es decision: entry %d, sha256:%s: %s, trace %s\n", stored.Sequence, hex.EncodeToString(sum[:]), outcomes[stored.Sequence-1], testTraceID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := logs.String(); got != want.String() {
		t.Fatalf("log %q, want %q", got, want.String())
	}
}

// Below a tenth of the room ES says every thousand entries how much is left and
// what to do, for the whole record and for the caller of the entry; above it,
// and between, it says nothing.
func TestESSaysInItsLogWhenTheRecordIsNearlyFull(t *testing.T) {
	const (
		plenty     = 50_000
		recordLine = "es decision: the record has room for %s more entries, and without room ES admits nothing: copy the oldest entries elsewhere and remove them with es state trim-decisions (.docs/system_overview/configuration.md, \"state\")"
		callerLine = "es decision: the record has room for %s more entries of the caller " + testGrantCaller + ", and without room ES refuses that caller: check why it sends so many requests, and trim the record with es state trim-decisions (.docs/system_overview/configuration.md, \"state\")"
	)
	for _, test := range []struct {
		room controlstate.DecisionRoom
		says string
	}{
		{controlstate.DecisionRoom{Record: 999_999, Caller: 99_999}, ""},
		{controlstate.DecisionRoom{Record: 101_000, Caller: plenty}, ""},
		{controlstate.DecisionRoom{Record: 100_000, Caller: plenty}, ""},
		{controlstate.DecisionRoom{Record: 99_001, Caller: plenty}, ""},
		{controlstate.DecisionRoom{Record: 99_000, Caller: plenty}, fmt.Sprintf(recordLine, "99000")},
		{controlstate.DecisionRoom{Record: 98_999, Caller: plenty}, ""},
		{controlstate.DecisionRoom{Record: 1_000, Caller: plenty}, fmt.Sprintf(recordLine, "1000")},
		{controlstate.DecisionRoom{Record: 0, Caller: plenty}, fmt.Sprintf(recordLine, "0")},
		{controlstate.DecisionRoom{Record: -1, Caller: plenty}, ""},
		{controlstate.DecisionRoom{Record: -1_000, Caller: plenty}, fmt.Sprintf(recordLine, "0")},
		{controlstate.DecisionRoom{Record: 500_000, Caller: 11_000}, ""},
		{controlstate.DecisionRoom{Record: 500_000, Caller: 10_000}, ""},
		{controlstate.DecisionRoom{Record: 500_000, Caller: 9_001}, ""},
		{controlstate.DecisionRoom{Record: 500_000, Caller: 9_000}, fmt.Sprintf(callerLine, "9000")},
		{controlstate.DecisionRoom{Record: 500_000, Caller: 8_999}, ""},
		{controlstate.DecisionRoom{Record: 500_000, Caller: 0}, fmt.Sprintf(callerLine, "0")},
		{controlstate.DecisionRoom{Record: 500_000, Caller: -1}, ""},
		{controlstate.DecisionRoom{Record: 500_000, Caller: -1_000}, fmt.Sprintf(callerLine, "0")},
	} {
		t.Run(fmt.Sprintf("%d and %d", test.room.Record, test.room.Caller), func(t *testing.T) {
			f := newDecisionFixture(t)
			logs := captureLog(t)
			f.service.decisions = roomyRecord{f.record, test.room}
			if _, refusal := f.run(OperationPrepare); refusal != nil {
				t.Fatal(refusal)
			}
			got := logs.String()
			if said := strings.Count(got, "es decision: the record has room for "); said != min(len(test.says), 1) {
				t.Fatalf("ES names the room left %d times: %q", said, got)
			}
			if test.says != "" {
				requireLogLine(t, got, test.says)
			}
		})
	}
}

// GET /health says that ES is not ready while the record takes no entry,
// because ES then refuses every request, and names the reason in the log.
func TestHealthReportsWhetherTheRecordTakesEntries(t *testing.T) {
	f := newDecisionFixture(t)
	f.service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResponse(t, w, http.StatusOK, map[string]any{"status": "healthy", "ready": true})
	}))
	logs := captureLog(t)
	left, leave := context.WithCancel(f.context())
	leave()
	available := func() bool { return f.service.Health(left).DecisionRecordAvailable }
	if !available() || strings.Contains(logs.String(), "the record of admission decisions") {
		t.Fatalf("health reports no record while it takes entries: %q", logs)
	}
	if got := recordedEntries(t, f.record); len(got) != 0 {
		t.Fatalf("health left %d entries in the record", len(got))
	}
	f.service.decisions = checkedRecord{f.record, fmt.Errorf("%w: no space left on device", controlstate.ErrUnavailable)}
	if available() {
		t.Fatal("health reports a record that takes no entry")
	}
	requireLogLine(t, logs.String(), "es health: the record of admission decisions takes no entry: "+controlstate.ErrUnavailable.Error()+": no space left on device")
	f.service.decisions = f.record
	if err := f.record.Close(); err != nil {
		t.Fatal(err)
	}
	if available() {
		t.Fatal("health reports a record that is closed")
	}
	requireLogLine(t, logs.String(), "es health: the record of admission decisions takes no entry: "+controlstate.ErrClosed.Error())
	f.service.decisions = nil
	if !available() {
		t.Fatal("health misses the record of a Service that keeps none")
	}
}

// checkedRecord takes no entry, for the reason it is given.
type checkedRecord struct {
	controlstate.DecisionRecord
	failure error
}

func (r checkedRecord) CheckDecisionRecord(context.Context) error { return r.failure }

// roomyRecord says that the record has room left after each entry.
type roomyRecord struct {
	controlstate.DecisionRecord
	room controlstate.DecisionRoom
}

func (r roomyRecord) AppendDecision(ctx context.Context, decision controlstate.Decision) (controlstate.StoredDecision, controlstate.DecisionRoom, error) {
	stored, _, err := r.DecisionRecord.AppendDecision(ctx, decision)
	return stored, r.room, err
}

// The record holds no free text of a caller. Each request here carries the
// canary in one place that ES's answer quotes or could quote.
func TestTheRecordHoldsNoFreeTextOfTheCaller(t *testing.T) {
	const canary = "CANARY_41c9"
	// The messages that quote the request: the quote, which only the answer has,
	// and what stands before and after it, which the record holds too.
	quoting := map[string]struct{ before, quote, after string }{
		"environment key":    {"environment key is not allowed by the runtime interface", ": " + canary, ""},
		"malformed env key":  {"environment key must be ASCII letters, digits and underscores, not starting with a digit", `: "` + canary + `-"`, ""},
		"reserved env key":   {"environment key is reserved for runtime identity or control-plane use", ": EXEC_" + canary, ""},
		"runtime profile":    {"unsupported runtime profile", ` "` + canary + `"`, ""},
		"profile look-alike": {"annotation", ` "Execution-Substrate. Runtime-Profile"`, ` is not a runtime profile annotation: write it as "execution_substrate.runtime_profile"`},
		"mount target":       {"mount target_path is not declared by the runtime interface", ": /execution/mounts/" + canary, ""},
		"long env entry":     {"environment entry", " APP_MODE", " is longer than 131071 bytes, which Linux cannot start a program with: put the value in a mount"},
	}
	for name, change := range map[string]func(*PrepareRequest){
		"schema version":    func(r *PrepareRequest) { r.SchemaVersion = canary },
		"mode":              func(r *PrepareRequest) { r.Mode = canary },
		"artifact digest":   func(r *PrepareRequest) { r.Invocation.ArtifactDigest = canary },
		"derivation digest": func(r *PrepareRequest) { r.Invocation.DerivationSpecDigest = canary },
		"output ID":         func(r *PrepareRequest) { r.Invocation.OutputID = canary },
		"argv":              func(r *PrepareRequest) { r.Invocation.Argv = []string{canary + "${env}"} },
		"environment key":   func(r *PrepareRequest) { r.Invocation.Env = map[string]string{canary: "x"} },
		"malformed env key": func(r *PrepareRequest) { r.Invocation.Env = map[string]string{canary + "-": "x"} },
		"reserved env key":  func(r *PrepareRequest) { r.Invocation.Env = map[string]string{"EXEC_" + canary: "x"} },
		"env value":         func(r *PrepareRequest) { r.Invocation.Env = map[string]string{"APP_MODE": canary + "${env}"} },
		"long env entry": func(r *PrepareRequest) {
			r.Invocation.Env = map[string]string{"APP_MODE": canary + strings.Repeat("x", maxProcessStringBytes)}
		},
		"runtime profile": func(r *PrepareRequest) {
			r.Invocation.Annotations = map[string]string{runtimeProfileAnnotationKey: canary}
		},
		"profile look-alike": func(r *PrepareRequest) {
			r.Invocation.Annotations = map[string]string{"Execution-Substrate. Runtime-Profile": canary}
		},
		"annotation":             func(r *PrepareRequest) { r.Invocation.Annotations = map[string]string{canary: canary} },
		"mount digest":           func(r *PrepareRequest) { r.Invocation.Mounts[0].Source.ArtifactDigest = canary },
		"mount target":           func(r *PrepareRequest) { r.Invocation.Mounts[0].TargetPath = "/execution/mounts/" + canary },
		"mount target elsewhere": func(r *PrepareRequest) { r.Invocation.Mounts[0].TargetPath = "/" + canary },
	} {
		for _, operation := range []string{OperationPrepare, OperationSubmit} {
			t.Run(name+"/"+operation, func(t *testing.T) {
				f := newDecisionFixture(t)
				logs := captureLog(t)
				change(&f.request)
				_, refusal := f.run(operation)
				stored := 0
				if err := f.record.Decisions(context.Background(), 0, func(entry controlstate.StoredDecision) error {
					stored++
					if bytes.Contains(entry.Entry, []byte(canary)) {
						t.Errorf("the record holds the caller's text: %s", entry.Entry)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if stored != 1 {
					t.Fatalf("the record holds %d entries, want 1 (answer %+v)", stored, refusal)
				}
				if strings.Contains(logs.String(), canary) {
					t.Errorf("the log holds the caller's text: %q", logs.String())
				}
				if want, quotes := quoting[name]; quotes {
					answer := recordedEntries(t, f.record)[0].Answer
					if refusal == nil || refusal.Message != want.before+want.quote+want.after || answer == nil || answer.Message != want.before+want.after {
						t.Errorf("ES answered %+v and recorded %+v, want the message %q, with %q after its first %d bytes in the answer alone", refusal, answer, want.before+want.after, want.quote, len(want.before))
					}
				}
			})
		}
	}
}

// A mount archive entry path that is longer than the combined limit is shown
// shortened in the answer, and the record leaves the path out.
func TestTheRecordLeavesOutAMountArchiveEntryPath(t *testing.T) {
	const canary = "CANARY_41c9"
	const target = "/execution/mounts/config"
	path := mountPathOfBytes(t, 4096-len(target)-1, "a")
	path = canary + path[len(canary):]
	archive := mustRuntimeMountArchiveBytes(t, mountFile(path))
	f := newDecisionFixtureOf(t, newTrustRecheckFixtureWithMountArchives(t, [][]byte{archive}, target))
	runID, refusal := f.run(OperationSubmit)
	if runID != "" {
		t.Fatalf("a refused Submit made run %q", runID)
	}
	assertAdmissionError(t, refusal, http.StatusConflict, codeMountArtifactInvalid)
	shortened := shortenRuntimeMountMessagePath(path)
	wantRecorded := "mount payload archive entry together with its mount target is longer than 4095 bytes: " +
		"shorten the path or publish the artifact with a shorter mount target"
	if !strings.Contains(refusal.Message, shortened) || strings.Contains(refusal.Message, path) {
		t.Fatalf("the answer does not show the shortened entry path: %q", refusal.Message)
	}
	entries := recordedEntries(t, f.record)
	if len(entries) != 1 || entries[0].Outcome != controlstate.DecisionRefuse || entries[0].Answer == nil {
		t.Fatalf("the record holds %+v, want one refusal with an answer", entries)
	}
	answer := entries[0].Answer
	if answer.Status != http.StatusConflict || answer.Code != codeMountArtifactInvalid || answer.Message != wantRecorded {
		t.Fatalf("the record holds answer %+v, want %d %s %q", answer, http.StatusConflict, codeMountArtifactInvalid, wantRecorded)
	}
	if err := f.record.Decisions(context.Background(), 0, func(entry controlstate.StoredDecision) error {
		if bytes.Contains(entry.Entry, []byte(canary)) || bytes.Contains(entry.Entry, []byte(shortened)) {
			t.Errorf("the record holds the entry path: %s", entry.Entry)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// ES refuses a digest with white space around it, and the entry then names no
// artifact by it. So that space brings no text of the caller into the record,
// and no amount of it keeps the refusal out. ES looks at the digest of a mount
// once it has verified the artifact.
func TestADigestWithSpaceAroundItIsRefusedAndNotRecorded(t *testing.T) {
	for name, space := range map[string]string{
		"a little": " \t \t\t\n\u2003\u2028\u00a0",
		"a lot":    strings.Repeat(" ", controlstate.MaxDecisionBytes+1),
		"escaped":  strings.Repeat("\u2028", controlstate.MaxDecisionBytes/6+1),
	} {
		for _, test := range []struct {
			field, stage string
			known        int
			digestOf     func(*PrepareRequest) *string
		}{
			{"invocation.artifact_digest", "request", knowsRequest, func(r *PrepareRequest) *string { return &r.Invocation.ArtifactDigest }},
			{"mount source.artifact_digest", "artifact", knowsPublisher, func(r *PrepareRequest) *string { return &r.Invocation.Mounts[0].Source.ArtifactDigest }},
		} {
			for _, operation := range []string{OperationPrepare, OperationSubmit} {
				t.Run(name+"/"+test.field+"/"+operation, func(t *testing.T) {
					for _, around := range [][2]string{{space, ""}, {"", space}} {
						f := newDecisionFixture(t)
						digest := test.digestOf(&f.request)
						*digest = around[0] + *digest + around[1]
						_, refusal := f.run(operation)
						assertAdmissionError(t, refusal, http.StatusBadRequest, codeInvalidRequest)
						requireEntries(t, f.record, refusedAt(f.entry(operation, test.known), test.stage, refusal.Status, refusal.Code, test.field+" must be a labeled sha256 digest"))
					}
				})
			}
		}
	}
}

// withType is the fixture's artifact as a publisher would publish it under
// another type.
func (f preparedArtifactFixture) withType(t *testing.T, artifactType string) preparedArtifactFixture {
	t.Helper()
	identity := f.evidence.Claims.Package.Identity
	retyped, err := evidence.NewArtifactIdentity(identity.PayloadDigest, artifactType, identity.IntentDigest, identity.PublisherPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	f.evidence.Claims.Package.Identity = retyped
	return f.resealed(t)
}

// The publisher chooses an artifact's type, and nothing before ES bounds it. No
// type keeps a decision out of the record or changes ES's answer: an entry
// leaves out one that is no short name.
func TestNoArtifactTypeKeepsADecisionOutOfTheRecord(t *testing.T) {
	for name, artifactType := range map[string]string{
		"a short name":          "other-type/v1",
		"longer than the bound": strings.Repeat("x", controlstate.MaxDecisionBytes+1),
		"control characters":    "x\u009b2J\u202e\n",
	} {
		recorded := ""
		if name == "a short name" {
			recorded = artifactType
		}
		t.Run(name+"/artifact", func(t *testing.T) {
			for _, operation := range []string{OperationPrepare, OperationSubmit} {
				f := newDecisionFixture(t)
				artifact, signed := signedStaticScriptFixture(t)
				artifact.publicKey, artifact.privateKey = f.artifact.publicKey, f.artifact.privateKey
				f.artifact = artifact.withType(t, artifactType)
				f.service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, f.artifact, signed))
				f.request = f.artifact.prepareRequest()
				f.request.Mode = ExecutionModeAsync
				_, refusal := f.run(operation)
				// No workload grant names the other type, and the artifact asks
				// for network access.
				assertAdmissionError(t, refusal, http.StatusForbidden, codeNetworkAccessNotGranted)
				want := refusedAt(f.entry(operation, knowsProfile), "network_grant", refusal.Status, refusal.Code, refusal.Message)
				want.Artifact.Type = recorded
				requireEntries(t, f.record, want)
			}
		})
		t.Run(name+"/mount", func(t *testing.T) {
			f := newDecisionFixture(t)
			_, signed := signedStaticScriptFixture(t)
			archive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "config.txt", body: []byte("mount 0"), typeflag: '0', mode: 0o644})
			f.mount = f.mount.withType(t, artifactType)
			f.service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, f.artifact, signed).withMount(f.mount, archive))
			f.request.Invocation.Mounts[0].Source.ArtifactDigest = f.mount.discovery.Artifact.ArtifactDigest
			runID, refusal := f.run(OperationSubmit)
			if refusal != nil {
				t.Fatal(refusal)
			}
			want := f.entry(OperationSubmit, knowsMountPublisher)
			want.Run = &controlstate.DecisionRun{ID: runID}
			want.Mounts[0].Type = recorded
			requireEntries(t, f.record, want)
		})
	}
}

func TestTheRecordedArtifactTypeIsAShortName(t *testing.T) {
	types := map[string]bool{}
	for char := range 256 {
		types[string([]byte{byte(char)})] = strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+/-", byte(char)) >= 0
	}
	maps.Copy(types, map[string]bool{
		"static-script":               true,
		"application/vnd.x_Y+json-09": true,
		strings.Repeat("a", 128):      true,
		strings.Repeat("a", 129):      false,
		"":                            false,
		"two words":                   false,
		"static-script\n":             false,
		" static-script":              false,
		"static-script\nx":            false,
		"caf\u00e9":                   false,
	})
	for artifactType, recorded := range types {
		d := &decision{known: controlstate.Decision{Artifact: &controlstate.DecisionArtifact{}}}
		d.evidenceVerified(artifactType, workloadGrantEvidenceFacts{}, false)
		want := ""
		if recorded {
			want = artifactType
		}
		if got := d.known.Artifact.Type; got != want {
			t.Errorf("the type %.20q of %d bytes is recorded as %.20q", artifactType, len(artifactType), got)
		}
	}
}

// The longest entry that a request can make fits the record: eight mounts,
// every part at its longest, in the second entry of a run, which is longer than
// its admit. The SPIFFE standard limits an ID to 2,048 bytes, and the owner's SPIRE
// registrations keep to that.
func TestTheLongestEntryFitsTheRecord(t *testing.T) {
	f := newDecisionFixture(t)
	longestID := "spiffe://" + strings.Repeat("i", 2048-len("spiffe://"))
	facts := workloadGrantEvidenceFacts{publisherPrincipal: longestID, signerKeyID: longestSignerKeyID(t)}
	judge := func(d *decision) {
		d.evidenceRead(labeledDigest("e1"))
		d.evidenceVerified(strings.Repeat("t", 128), facts, true)
		if d.judged().Type == "" {
			t.Fatal("control: the longest type is left out")
		}
	}
	d := &decision{record: f.record, known: f.entry(OperationSubmit, knowsTrust)}
	d.known.Caller = longestID
	d.artifact(labeledDigest("a1"))
	judge(d)
	d.mounts(longestMounts(t))
	for index := range maxRuntimeMounts {
		d.judgeMount(index)
		judge(d)
	}
	d.profile(runtimeProfileDefaultStaticScript, runLimits{timeoutSeconds: esconfig.MaximumRunLimit, cpu: esconfig.MaximumRunLimit, memoryMB: esconfig.MaximumRunLimit})
	d.lane(strings.Repeat("l", 63))
	if refusal := d.admit(f.context(), executionLocator{RunID: "run-" + strings.Repeat("0", 32)}); refusal != nil {
		t.Fatalf("the admit: %+v", refusal)
	}
	d.notConfirmed()
	refusal := &Error{Status: http.StatusServiceUnavailable, Code: strings.Repeat("c", 64), Message: strings.Repeat("m", 512)}
	d.close(f.context(), &refusal)
	if entries := recordedEntries(t, f.record); len(entries) != 2 || entries[1].Outcome != controlstate.DecisionUnknown {
		t.Fatalf("the record holds %d entries, want the admit and what followed it", len(entries))
	}
	if err := f.record.Decisions(context.Background(), 1, func(stored controlstate.StoredDecision) error {
		t.Logf("the longest entry has %d bytes", len(stored.Entry))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// longestMounts are as many mounts as a request can have, each at a target path
// that is as long as ES takes and holds characters that JSON writes in six
// bytes each.
func longestMounts(t *testing.T) []RuntimeMount {
	t.Helper()
	at := func(index, length int) RuntimeMount {
		target := fmt.Sprintf("%s/%d", runtimeMountRoot, index)
		for len(target) < length {
			target += "/" + strings.Repeat("\x01", min(255, length-len(target)-1))
		}
		return RuntimeMount{Source: MountSource{ArtifactDigest: labeledDigest("a1")}, TargetPath: target, ReadOnly: true}
	}
	var longest, longer []RuntimeMount
	for index := range maxRuntimeMounts {
		longest = append(longest, at(index, 512))
		longer = append(longer, at(index, 513))
	}
	if err := validateRuntimeMounts(longest); err != nil {
		t.Fatalf("control: mounts at the longest target paths: %+v", err)
	}
	for _, mount := range longer {
		if validateRuntimeMounts([]RuntimeMount{mount}) == nil {
			t.Fatal("control: ES takes a longer target path")
		}
	}
	return longest
}

// longestSignerKeyID is a signer key ID of 256 bytes, the most that es/config
// lets a workload grant name.
func longestSignerKeyID(t *testing.T) string {
	t.Helper()
	validate := func(keyID string) error {
		return esconfig.WorkloadGrantsConfig{Rules: []esconfig.WorkloadGrantRuleConfig{{
			ID:                 "longest",
			PublisherPrincipal: "spiffe://" + callerauth.TrustDomain + "/operator/local",
			CallerPrincipal:    "spiffe://" + callerauth.TrustDomain + "/operator/local",
			SignerKeyID:        keyID,
			ArtifactType:       "static-script",
			RuntimeProfile:     esconfig.WorkloadGrantRuntimeProfileDefault,
		}}}.Validate("grants")
	}
	longest := strings.Repeat("k", 256)
	if err := validate(longest); err != nil {
		t.Fatalf("control: a grant with a signer key ID of %d bytes: %v", len(longest), err)
	}
	if validate(longest+"k") == nil {
		t.Fatalf("control: a grant can name a signer key ID longer than %d bytes", len(longest))
	}
	return longest
}

// NewService opens the record in the installation database and names the
// configuration and the build in it. No path makes a Service for the API
// without one.
func TestNewServiceRecordsIntoTheInstallationDatabase(t *testing.T) {
	cfg := newExecutionRootStartupTestConfig(t, physicalTestTempDir(t), physicalTestTempDir(t))
	service, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if service.decisions == nil || service.decisions != controlstate.DecisionRecord(service.trustFloor.(controlstate.Database)) {
		t.Fatalf("NewService set the record %v over the database %v", service.decisions, service.trustFloor)
	}
	if service.runs == nil || service.runs != controlstate.RunRecords(service.trustFloor.(controlstate.Database)) {
		t.Fatalf("NewService set the run records %v over the database %v", service.runs, service.trustFloor)
	}
	ctx := WithRequestBody(testCallerContext(), []byte("not a request"))
	refusal := &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invalid request body"}
	if got := service.RefuseRequest(ctx, OperationSubmit, refusal); got != refusal {
		t.Fatalf("the recorded refusal became %+v", got)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	record, err := controlstate.Open(context.Background(), cfg.State.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer record.Close()
	requireEntries(t, record, controlstate.Decision{
		Operation: OperationSubmit,
		Outcome:   controlstate.DecisionRefuse,
		Stage:     "request",
		Answer:    &controlstate.DecisionAnswer{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "invalid request body"},
		Caller:    testGrantCaller,
		Request:   controlstate.DecisionRequest{Digest: controlstate.DigestText(sha256.Sum256([]byte("not a request")))},
		// A Config made without a file has no digest, and a test build no
		// release unless it was built with git information.
		Release: decisionReleaseOf(service.operationalRelease),
	})
}

// A request that ES could not read whole has no digest, because ES does not
// know all its bytes.
func TestARefusalOfAnUnreadRequestNamesNoDigest(t *testing.T) {
	f := newDecisionFixture(t)
	refusal := f.service.RefuseRequest(testCallerContext(), OperationPrepare, &Error{Status: http.StatusRequestEntityTooLarge, Code: "request_too_large", Message: "too long"})
	want := f.entry(OperationPrepare, knowsRequest)
	want.Request = controlstate.DecisionRequest{}
	requireEntries(t, f.record, refusedAt(want, "request", refusal.Status, refusal.Code, refusal.Message))
}

func TestTheRecordNamesTheConfigurationFileAndTheBuild(t *testing.T) {
	if got := decisionConfigOf(esconfig.Config{}); got != nil {
		t.Fatalf("a configuration without a file has the digest %+v", got)
	}
	const release = "build\t-buildmode=exe\nbuild\tvcs.revision=0123456789abcdef0123456789abcdef01234567\nbuild\tvcs.modified=false\nexe\tfedcba\n"
	want := controlstate.DecisionRelease{Revision: "0123456789abcdef0123456789abcdef01234567", Executable: "fedcba"}
	if got := decisionReleaseOf(release); got == nil || *got != want {
		t.Fatalf("release %+v, want %+v", got, want)
	}
	for _, without := range []string{"", "build\tvcs.revision=0123\n", "exe\tfedcba\n", "dep\tbuild\tvcs.revision=0123\nexe\tfedcba\n"} {
		if got := decisionReleaseOf(without); got != nil {
			t.Fatalf("%q names the release %+v", without, got)
		}
	}
}

// Every message of an ES error is fixed text, except the ones listed here. The
// record of admission decisions stores the message, so a message that takes in
// text of the request or of a payload must be made by quotingRequestError, and
// a new one that is not fixed must be looked at and listed.
func TestEveryMessageThatIsNotFixedIsKnown(t *testing.T) {
	for _, view := range loadTypedProductionPackages(t, "./es/admission") {
		pkg := requireTypedProductionPackage(t, view.packages, "execution-substrate/es/admission")
		got := messagesNotFixed(t, pkg)
		want := []string{
			// Messages that quote the request: the record leaves the quote out.
			`quotingRequestError(quoted): " %q" of requested`,
			`quotingRequestError(quoted): " %q" of lookalikes[0]`,
			`quotingRequestError(quoted): ": %q" of key`,
			`quotingRequestError(quoted): ": " + key`,
			`quotingRequestError(quoted): ": " + key`,
			`quotingRequestError(quoted): ": " + mount.TargetPath`,
			`quotingRequestError(quoted): " " + key`,
			`quotingRequestError(quoted): " %q" of shortenRuntimeMountMessagePath(cleaned)`,
			// A status number of a dependency's answer.
			`fetchPayloadBytesWithin: "artifact payload read returned status %d" of fetchErr.status`,
			`fetchJob: "execution runtime returned status %d" of response.StatusCode`,
			`fetchProjectedAllocation: "execution runtime returned status %d" of response.StatusCode`,
			`fetchTaskLogs: "execution logs returned status %d" of response.StatusCode`,
			`stopJob: "execution cancel returned status %d" of response.StatusCode`,
			// The name of a field, and a limit of ES or of its owner.
			`aboveRunLimitError: "%s must be at most %d" of field`,
			`resourceLimitExceededError: "%s is above the owner's maximum for runtime profile agent/v1: ask for at most %d" of field, maximum`,
			// Why a log may have parts missing: one of two fixed texts, and no
			// answer to a prepare or a submit.
			`logsIncompleteError: reason + ": ask again with ?allow_incomplete=true to get what is there"`,
			// How a run ended whose result may be incomplete: one of five fixed
			// texts, and no answer to a prepare or a submit.
			`resultIncompleteError: how + ": ask again with ?allow_incomplete=true to get what is there"`,
			// Another ES error's message, itself one of these.
			`remapMountArtifactPreparationError: err.Message`,
			// Errors of functions whose errors are all fixed text
			// (requireFixedErrors).
			`materializeValidatedRuntimeMounts: err.Error()`,
			`resolveExecutionForSubmit: reservedErr.Error()`,
			`resolveRuntimeMounts: archiveErr.Error()`,
			`validateRuntimeMounts: err.Error()`,
			// A content policy's message, fixed where the policy denies, and one
			// of the fixed messages for a Submit that has ended
			// (requireFixedErrors).
			`policyDenialError: message`,
			`requestEndedSubmissionError: message`,
		}
		sortedWant := append([]string(nil), want...)
		slices.Sort(sortedWant)
		if !slices.Equal(got, sortedWant) {
			t.Errorf("%s/%s: the messages that are not fixed are:\n%s\nwant:\n%s", view.target.goos, view.target.goarch, strings.Join(got, "\n"), strings.Join(sortedWant, "\n"))
		}
		requireFixedErrors(t, pkg)
	}
}

// messagesNotFixed lists every value that is not a constant and becomes the
// message of an Error: in a literal, by an assignment, or as the argument of
// a function that takes the message. record is held to quotingRequestError.
func messagesNotFixed(t *testing.T, pkg *typedProductionPackage) []string {
	t.Helper()
	admissionError := pkg.pkg.Scope().Lookup("Error").Type()
	isError := func(typ types.Type) bool {
		if pointer, ok := typ.(*types.Pointer); ok {
			typ = pointer.Elem()
		}
		return typ != nil && types.Identical(typ, admissionError)
	}
	var found []string
	literals := 0
	// message reports how value is not constant, or "" when it is.
	message := func(value ast.Expr) string {
		if pkg.info.Types[value].Value != nil {
			return ""
		}
		if call, ok := value.(*ast.CallExpr); ok && types.ExprString(call.Fun) == "fmt.Sprintf" {
			var dynamic []string
			for _, argument := range call.Args[1:] {
				if pkg.info.Types[argument].Value == nil {
					dynamic = append(dynamic, types.ExprString(argument))
				}
			}
			if pkg.info.Types[call.Args[0]].Value == nil {
				dynamic = append(dynamic, "a format that is not fixed")
			}
			if len(dynamic) == 0 {
				return ""
			}
			return types.ExprString(call.Args[0]) + " of " + strings.Join(dynamic, ", ")
		}
		return types.ExprString(value)
	}
	for _, file := range pkg.files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			// makers are the string parameters of this function, and of the
			// function literals in it, that become a message.
			parameters := make(map[types.Object]bool)
			ast.Inspect(function, func(node ast.Node) bool {
				if fields, ok := node.(*ast.FuncType); ok && fields.Results != nil && len(fields.Results.List) == 1 && isError(pkg.info.TypeOf(fields.Results.List[0].Type)) {
					for _, field := range fields.Params.List {
						for _, name := range field.Names {
							if name.Name == "message" {
								parameters[pkg.info.Defs[name]] = true
							}
						}
					}
				}
				return true
			})
			add := func(site string, value ast.Expr) {
				if name, ok := value.(*ast.Ident); ok && parameters[pkg.info.Uses[name]] {
					return // a maker's own parameter: its callers are read instead
				}
				if text := message(value); text != "" {
					found = append(found, site+": "+text)
				}
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.CompositeLit:
					if !isError(pkg.info.TypeOf(node)) {
						break
					}
					literals++
					for _, element := range node.Elts {
						field, ok := element.(*ast.KeyValueExpr)
						if !ok {
							t.Errorf("%s: an Error literal without field names", function.Name.Name)
							continue
						}
						switch name := field.Key.(*ast.Ident).Name; {
						case function.Name.Name == "quotingRequestError":
						case name == "Message":
							add(function.Name.Name, field.Value)
						case name == "record":
							t.Errorf("%s sets Error.record; only quotingRequestError may", function.Name.Name)
						}
					}
				case *ast.AssignStmt:
					for _, target := range node.Lhs {
						if selector, ok := target.(*ast.SelectorExpr); ok && isError(pkg.info.TypeOf(selector.X)) {
							t.Errorf("%s changes a field of an Error: %s", function.Name.Name, types.ExprString(target))
						}
					}
				case *ast.CallExpr:
					signature, ok := pkg.info.TypeOf(node.Fun).(*types.Signature)
					if !ok || signature.Results().Len() != 1 || !isError(signature.Results().At(0).Type()) {
						break
					}
					for i := range signature.Params().Len() {
						switch signature.Params().At(i).Name() {
						case "message", "before", "after":
							add(function.Name.Name, node.Args[i])
						case "quoted":
							if text := message(node.Args[i]); text != "" {
								found = append(found, "quotingRequestError(quoted): "+text)
							}
						}
					}
				}
				return true
			})
		}
	}
	if literals < 60 {
		t.Errorf("control: read %d Error literals; the package has many more", literals)
	}
	slices.Sort(found)
	return found
}

// requireFixedErrors requires that every error made in the files whose errors
// become messages is fixed text or a quotingRequestError with fixed text
// before and after its quoted text, that a content policy denies with a fixed
// message, and that the message for a Submit that has ended is one of fixed
// ones.
func requireFixedErrors(t *testing.T, pkg *typedProductionPackage) {
	t.Helper()
	made, denials, endings := 0, 0, 0
	for name, file := range pkg.files {
		base := filepath.Base(name)
		for _, declaration := range file.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && function.Name.Name == "requestEndedSubmissionError" {
				ast.Inspect(function, func(node ast.Node) bool {
					assignment, ok := node.(*ast.AssignStmt)
					if !ok || types.ExprString(assignment.Lhs[0]) != "message" {
						return true
					}
					endings++
					if len(assignment.Rhs) != 1 || pkg.info.Types[assignment.Rhs[0]].Value == nil {
						t.Errorf("%s: a text for a Submit that has ended is not fixed", base)
					}
					return true
				})
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			arguments := call.Args
			switch called := types.ExprString(call.Fun); {
			case called == "DenyAdmissionPolicyDecision":
				denials++
				arguments = call.Args[2:3]
			case (base == "mounts.go" || base == "runtimeidentity.go") && called == "quotingRequestError":
				made++
				arguments = []ast.Expr{call.Args[2], call.Args[4]}
			case (base == "mounts.go" || base == "runtimeidentity.go") && (called == "fmt.Errorf" || called == "errors.New"):
				made++
			default:
				return true
			}
			for _, argument := range arguments {
				fixed := pkg.info.Types[argument].Value != nil
				if call, ok := argument.(*ast.CallExpr); ok && types.ExprString(call.Fun) == "fmt.Sprintf" {
					fixed = true
					for _, value := range call.Args {
						if pkg.info.Types[value].Value == nil {
							fixed = false
						}
					}
				}
				if !fixed {
					t.Errorf("%s: a text that becomes a message takes in %s", base, types.ExprString(argument))
				}
			}
			return true
		})
	}
	if made < 30 || denials < 2 || endings != 3 {
		t.Errorf("control: read %d errors in mounts.go and runtimeidentity.go, %d denials and %d texts for a Submit that has ended", made, denials, endings)
	}
}
