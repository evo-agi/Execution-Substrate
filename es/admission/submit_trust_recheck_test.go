package admission

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
)

// Submit reads the trust model twice: once when the admission starts and once
// more after the run is staged, immediately before the Nomad register
// (recheckTrustBeforeRegister). A revocation EGS starts serving while the
// admission still fetches artifacts, asks Nomad about its token or stages
// files therefore stops the run before Nomad has it. These tests hold one
// dependency request of a Submit until EGS has changed what it serves.

// heldRoundTripper holds the first request whose path is path until the test
// releases it, and passes every other request on.
type heldRoundTripper struct {
	next    http.RoundTripper
	path    string
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func holdRequest(t *testing.T, client *http.Client, path string) *heldRoundTripper {
	t.Helper()
	held := &heldRoundTripper{next: client.Transport, path: path, entered: make(chan struct{}), release: make(chan struct{})}
	client.Transport = held
	t.Cleanup(held.let)
	return held
}

func (h *heldRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path == h.path {
		first := false
		h.once.Do(func() { first = true })
		if first {
			close(h.entered)
			<-h.release
		}
	}
	return h.next.RoundTrip(request)
}

func (h *heldRoundTripper) let() {
	select {
	case <-h.release:
	default:
		close(h.release)
	}
}

func (h *heldRoundTripper) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-h.entered:
	case <-time.After(30 * time.Second):
		t.Fatalf("no request to %s within 30 s", h.path)
	}
}

// nomadJobLog counts the Nomad registrations and keeps each job's task meta.
type nomadJobLog struct {
	mu    sync.Mutex
	metas []map[string]any
	// trustReads is the number of EGS trust requests when each job arrived.
	trustReads []int
}

func (l *nomadJobLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.metas)
}

func newMetaRecordingNomadClient(t *testing.T, log *nomadJobLog, egs *operationalTrustAuthority) *nomadClient {
	t.Helper()
	return newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/jobs" {
			t.Errorf("unexpected Nomad request %s %q", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read Nomad job: %v", err)
		}
		var job struct {
			Job struct {
				TaskGroups []struct {
					Tasks []struct {
						Meta map[string]any `json:"Meta"`
					} `json:"Tasks"`
				} `json:"TaskGroups"`
			} `json:"Job"`
		}
		if err := json.Unmarshal(body, &job); err != nil || len(job.Job.TaskGroups) != 1 || len(job.Job.TaskGroups[0].Tasks) != 1 {
			t.Errorf("Nomad job is not one group with one task: %v", err)
		}
		log.mu.Lock()
		log.metas = append(log.metas, job.Job.TaskGroups[0].Tasks[0].Meta)
		log.trustReads = append(log.trustReads, egs.count())
		log.mu.Unlock()
		_, _ = w.Write([]byte(`{"EvalID":"eval-trust-recheck"}`))
	}))
}

// trustRecheckFixture is a Service whose Submit of one static-script artifact
// with one mount succeeds against a synthetic ARS, EGS and Nomad.
type trustRecheckFixture struct {
	t           *testing.T
	service     *Service
	egs         *operationalTrustAuthority
	nomad       *nomadJobLog
	artifact    preparedArtifactFixture
	mount       preparedArtifactFixture
	mounts      []preparedArtifactFixture
	request     PrepareRequest
	stagingRoot string
}

func newTrustRecheckFixture(t *testing.T) *trustRecheckFixture {
	t.Helper()
	return newTrustRecheckFixtureMounting(t, "/execution/mounts/config")
}

// newTrustRecheckFixtureMounting mounts the one mount artifact at each target.
func newTrustRecheckFixtureMounting(t *testing.T, targets ...string) *trustRecheckFixture {
	t.Helper()
	return newTrustRecheckFixtureWithMountArtifacts(t, 1, targets...)
}

// newTrustRecheckFixtureWithMountArtifacts builds count mount artifacts with
// different payloads and mounts the i-th target from artifact i modulo count.
func newTrustRecheckFixtureWithMountArtifacts(t *testing.T, count int, targets ...string) *trustRecheckFixture {
	t.Helper()
	var archives [][]byte
	for i := 0; i < count; i++ {
		archives = append(archives, mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "config.txt", body: []byte(fmt.Sprintf("mount %d", i)), typeflag: '0', mode: 0o644}))
	}
	return newTrustRecheckFixtureWithMountArchives(t, archives, targets...)
}

// newTrustRecheckFixtureWithMountArchives builds one mount artifact from each
// archive and mounts the i-th target from artifact i modulo their count.
func newTrustRecheckFixtureWithMountArchives(t *testing.T, archives [][]byte, targets ...string) *trustRecheckFixture {
	t.Helper()
	count := len(archives)
	artifact, signed := signedStaticScriptFixture(t)
	artifact = artifact.withMountTargets(t, targets...).withNetworkAccess(t)
	var mounts []preparedArtifactFixture
	for _, archive := range archives {
		mount := artifact.withPayload(t, archive)
		for _, other := range append([]preparedArtifactFixture{artifact}, mounts...) {
			if mount.discovery.Artifact.ArtifactDigest == other.discovery.Artifact.ArtifactDigest {
				t.Fatal("control: each mount must be another artifact")
			}
		}
		mounts = append(mounts, mount)
	}
	service, stagingRoot, _ := newAdmissionTestService(t, artifact)
	egs := attachOperationalTrustAuthority(t, service, artifact.trustModel)
	service.admissionPolicyEvaluator = payloadBlindAdmissionPolicy{}
	var handler http.Handler = newSignedPayloadHandler(t, artifact, signed).withMount(mounts[0], archives[0])
	for i := 1; i < count; i++ {
		handler = moreMountsHandler{t: t, next: handler, mount: mounts[i], payload: archives[i]}
	}
	service.arsClient = newResolvedPlanDependencyClient(t, handler)
	nomad := &nomadJobLog{}
	service.nomadClient = newMetaRecordingNomadClient(t, nomad, egs)
	request := artifact.prepareRequest()
	request.Mode = ExecutionModeAsync
	for i, target := range targets {
		request.Invocation.Mounts = append(request.Invocation.Mounts, RuntimeMount{
			Source:     MountSource{ArtifactDigest: mounts[i%count].discovery.Artifact.ArtifactDigest},
			TargetPath: target,
			ReadOnly:   true,
		})
	}
	egs.reset()
	return &trustRecheckFixture{t: t, service: service, egs: egs, nomad: nomad, artifact: artifact, mount: mounts[0],
		mounts: mounts, request: request, stagingRoot: stagingRoot}
}

// moreMountsHandler serves one more mount artifact's discovery record,
// evidence and payload in front of next.
type moreMountsHandler struct {
	t       *testing.T
	next    http.Handler
	mount   preparedArtifactFixture
	payload []byte
}

func (h moreMountsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/artifacts/" + h.mount.discovery.Artifact.ArtifactDigest + "/discovery":
		writeJSONResponse(h.t, w, http.StatusOK, h.mount.discovery)
	case "/v1/blobs/" + h.mount.discovery.Evidence.Digest + ":json":
		_, _ = w.Write(servedJSONDocument(h.t, h.mount.evidence))
	case "/v1/blobs/" + h.mount.discovery.Payload.Digest + ":bytes":
		_, _ = w.Write(h.payload)
	default:
		h.next.ServeHTTP(w, r)
	}
}

type submitOutcome struct {
	result SubmitResult
	err    *Error
}

// submitWhileHeld starts a Submit, waits until it sends the held request,
// calls change, releases the request and returns the Submit's answer.
func (f *trustRecheckFixture) submitWhileHeld(held *heldRoundTripper, change func()) (SubmitResult, *Error) {
	f.t.Helper()
	done := make(chan submitOutcome, 1)
	go func() {
		result, err := f.service.Submit(testCallerContext(), f.request)
		done <- submitOutcome{result: result, err: err}
	}()
	held.waitEntered(f.t)
	change()
	held.let()
	select {
	case outcome := <-done:
		return outcome.result, outcome.err
	case <-time.After(60 * time.Second):
		f.t.Fatal("Submit did not answer within 60 s")
		return SubmitResult{}, nil
	}
}

func (f *trustRecheckFixture) revoking(edit func(*egscontract.RuntimeTrustPolicy)) egscontract.RuntimeTrustPolicy {
	trust := snapshotRuntimeTrustModel(f.artifact.trustModel)
	edit(&trust)
	return trust
}

func (f *trustRecheckFixture) payloadPath() string {
	return "/v1/blobs/" + f.artifact.discovery.Payload.Digest + ":bytes"
}

func (f *trustRecheckFixture) mountPayloadPath() string {
	return "/v1/blobs/" + f.mount.discovery.Payload.Digest + ":bytes"
}

// assertRefusedBeforeNomad checks the refusal and that no job reached Nomad,
// after exactly the two trust reads of a Submit.
func (f *trustRecheckFixture) assertRefusedBeforeNomad(result SubmitResult, err *Error, status int, code, message string) {
	f.t.Helper()
	assertAdmissionError(f.t, err, status, code)
	if message != "" && err.Message != message {
		f.t.Fatalf("refusal message %q, want %q", err.Message, message)
	}
	if result.Submitted || result.RunID != "" || f.nomad.count() != 0 {
		f.t.Fatalf("a refused Submit registered a job: result=%+v nomad=%d", result, f.nomad.count())
	}
	if reads := f.egs.count(); reads != 2 {
		f.t.Fatalf("the Submit read the trust model %d times, want 2", reads)
	}
}

// The main artifact is revoked while ES fetches its payload from ARS.
func TestSubmitRefusesAnArtifactRevokedWhileItsPayloadIsFetched(t *testing.T) {
	f := newTrustRecheckFixture(t)
	held := holdRequest(t, f.service.arsClient.client, f.payloadPath())
	result, err := f.submitWhileHeld(held, func() {
		f.egs.serve(f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
			trust.ArtifactPolicy.RevokedArtifacts = []string{f.artifact.discovery.Artifact.ArtifactDigest}
		}))
	})
	f.assertRefusedBeforeNomad(result, err, http.StatusForbidden, codeArtifactRevoked, "artifact is revoked by the TrustModel")
}

// The main artifact is revoked while ES asks Nomad about its own token, after
// every artifact has been fetched and judged.
func TestSubmitRefusesAnArtifactRevokedWhileNomadIsAskedAboutTheToken(t *testing.T) {
	f := newTrustRecheckFixture(t)
	held := holdRequest(t, f.service.nomadClient.client, "/v1/acl/token/self")
	result, err := f.submitWhileHeld(held, func() {
		f.egs.serve(f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
			trust.ArtifactPolicy.RevokedArtifacts = []string{f.artifact.discovery.Artifact.ArtifactDigest}
		}))
	})
	f.assertRefusedBeforeNomad(result, err, http.StatusForbidden, codeArtifactRevoked, "artifact is revoked by the TrustModel")
}

// A mount's artifact is revoked while ES fetches the mount's payload: the
// second check judges the mounts too, and answers as the first check would.
func TestSubmitRefusesAMountArtifactRevokedWhileItsPayloadIsFetched(t *testing.T) {
	f := newTrustRecheckFixture(t)
	held := holdRequest(t, f.service.arsClient.client, f.mountPayloadPath())
	result, err := f.submitWhileHeld(held, func() {
		f.egs.serve(f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
			trust.ArtifactPolicy.RevokedArtifacts = []string{f.mount.discovery.Artifact.ArtifactDigest}
		}))
	})
	f.assertRefusedBeforeNomad(result, err, http.StatusConflict, codeMountArtifactInvalid, "artifact is revoked by the TrustModel")
}

// Of two mount artifacts, the second is revoked while ES fetches its payload:
// the second check judges every mount, not only the first.
func TestSubmitRefusesTheSecondOfTwoMountArtifactsRevokedWhileItsPayloadIsFetched(t *testing.T) {
	f := newTrustRecheckFixtureWithMountArtifacts(t, 2, "/execution/mounts/config", "/execution/mounts/second")
	second := f.mounts[1]
	held := holdRequest(t, f.service.arsClient.client, "/v1/blobs/"+second.discovery.Payload.Digest+":bytes")
	result, err := f.submitWhileHeld(held, func() {
		f.egs.serve(f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
			trust.ArtifactPolicy.RevokedArtifacts = []string{second.discovery.Artifact.ArtifactDigest}
		}))
	})
	f.assertRefusedBeforeNomad(result, err, http.StatusConflict, codeMountArtifactInvalid, "artifact is revoked by the TrustModel")

	// Control: with neither revoked, the same Submit registers a job whose
	// task meta lists both mount artifacts, sorted.
	g := newTrustRecheckFixtureWithMountArtifacts(t, 2, "/execution/mounts/config", "/execution/mounts/second")
	result, err = g.service.Submit(testCallerContext(), g.request)
	if err != nil || !result.Submitted || g.nomad.count() != 1 {
		t.Fatalf("control submit: result=%+v err=%+v nomad=%d", result, err, g.nomad.count())
	}
	want := []string{g.mounts[0].discovery.Artifact.ArtifactDigest, g.mounts[1].discovery.Artifact.ArtifactDigest}
	slices.Sort(want)
	if got := g.nomad.metas[0][nomadTaskMetaMountArtifactDigestsKey]; got != strings.Join(want, ",") {
		t.Fatalf("task meta %s = %v, want %q", nomadTaskMetaMountArtifactDigestsKey, got, strings.Join(want, ","))
	}
}

// The key that sealed the artifact is revoked while ES asks Nomad about its
// token: the second check judges the signer as well as the digest.
func TestSubmitRefusesASignerRevokedWhileNomadIsAskedAboutTheToken(t *testing.T) {
	f := newTrustRecheckFixture(t)
	held := holdRequest(t, f.service.nomadClient.client, "/v1/acl/token/self")
	result, err := f.submitWhileHeld(held, func() {
		f.egs.serve(f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
			trust.SignerPolicy.RevokedSigners = []string{f.artifact.evidence.Seal.KeyID}
		}))
	})
	f.assertRefusedBeforeNomad(result, err, http.StatusForbidden, codeSignerRevoked, "provenance signer is revoked by the TrustModel")
}

// EGS stops answering after the admission's first trust read: the second read
// fails, and the Submit is refused rather than registered.
func TestSubmitRefusesWhenEGSFailsAtTheSecondTrustRead(t *testing.T) {
	f := newTrustRecheckFixture(t)
	held := holdRequest(t, f.service.nomadClient.client, "/v1/acl/token/self")
	result, err := f.submitWhileHeld(held, func() { f.egs.failing(true) })
	f.assertRefusedBeforeNomad(result, err, http.StatusServiceUnavailable, "trust_model_unavailable", "trust model is unavailable")
}

// The same two refusals for a Submit without mounts, the common case (check
// 01 of the revocation-in-flight repair): the second read is not tied to the
// mounts, and its refusal stops a run that has none.
func TestSubmitWithoutMountsRefusesAnArtifactRevokedWhileNomadIsAskedAboutTheToken(t *testing.T) {
	f := newTrustRecheckFixture(t)
	f.request.Invocation.Mounts = nil
	held := holdRequest(t, f.service.nomadClient.client, "/v1/acl/token/self")
	result, err := f.submitWhileHeld(held, func() {
		f.egs.serve(f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
			trust.ArtifactPolicy.RevokedArtifacts = []string{f.artifact.discovery.Artifact.ArtifactDigest}
		}))
	})
	f.assertRefusedBeforeNomad(result, err, http.StatusForbidden, codeArtifactRevoked, "artifact is revoked by the TrustModel")
}

func TestSubmitWithoutMountsRefusesWhenEGSFailsAtTheSecondTrustRead(t *testing.T) {
	f := newTrustRecheckFixture(t)
	f.request.Invocation.Mounts = nil
	held := holdRequest(t, f.service.nomadClient.client, "/v1/acl/token/self")
	result, err := f.submitWhileHeld(held, func() { f.egs.failing(true) })
	f.assertRefusedBeforeNomad(result, err, http.StatusServiceUnavailable, "trust_model_unavailable", "trust model is unavailable")
}

// Control: with nothing changed, a Submit without mounts registers once,
// after exactly two trust reads, and its task meta has no mount digests.
func TestSubmitWithoutMountsReadsTrustTwiceAndRegisters(t *testing.T) {
	f := newTrustRecheckFixture(t)
	f.request.Invocation.Mounts = nil
	result, err := f.service.Submit(testCallerContext(), f.request)
	if err != nil || !result.Submitted || f.nomad.count() != 1 || f.egs.count() != 2 || f.nomad.trustReads[0] != 2 {
		t.Fatalf("submit without mounts: result=%+v err=%+v registrations=%d trust reads=%d", result, err, f.nomad.count(), f.egs.count())
	}
	if _, present := f.nomad.metas[0][nomadTaskMetaMountArtifactDigestsKey]; present {
		t.Fatal("a run without mounts has the mount digests key in its task meta")
	}
}

// EGS goes back to an older sequence after the first trust read: the second
// read goes through the Service's sequence rule, which refuses older trust.
func TestSubmitRefusesOlderTrustAtTheSecondTrustRead(t *testing.T) {
	f := newTrustRecheckFixture(t)
	f.egs.serve(f.revoking(func(trust *egscontract.RuntimeTrustPolicy) {
		trust.ArtifactPolicy.RevokedArtifacts = []string{"sha256:" + strings.Repeat("e", 64)}
	}))
	newer := f.egs.current()
	f.egs.reset()
	held := holdRequest(t, f.service.nomadClient.client, "/v1/acl/token/self")
	result, err := f.submitWhileHeld(held, func() { f.egs.serveAt(f.artifact.trustModel, newer-1) })
	f.assertRefusedBeforeNomad(result, err, http.StatusServiceUnavailable, "trust_model_unavailable", "trust model is unavailable")
}

// With nothing changed, a Submit reads the trust model exactly twice and
// registers once. The second read comes after the run is staged and before
// the job reaches Nomad, and it is the last trust read before the register.
func TestSubmitReadsTrustASecondTimeAfterStagingAndBeforeTheRegister(t *testing.T) {
	f := newTrustRecheckFixture(t)
	var staged []string
	var registeredAtSecondRead int
	f.egs.observe(func() {
		if f.egs.count() != 2 {
			return
		}
		entries, err := os.ReadDir(f.stagingRoot)
		if err != nil {
			t.Errorf("read staging root: %v", err)
			return
		}
		for _, entry := range entries {
			staged = append(staged, entry.Name())
		}
		registeredAtSecondRead = f.nomad.count()
	})
	result, err := f.service.Submit(testCallerContext(), f.request)
	if err != nil || !result.Submitted || f.nomad.count() != 1 {
		t.Fatalf("submit: result=%+v err=%+v nomad=%d", result, err, f.nomad.count())
	}
	if reads := f.egs.count(); reads != 2 {
		t.Fatalf("a Submit read the trust model %d times, want 2", reads)
	}
	if len(staged) != 1 || staged[0] != result.RunID || registeredAtSecondRead != 0 {
		t.Fatalf("at the second trust read: staged %v (want [%s]), jobs in Nomad %d (want 0)", staged, result.RunID, registeredAtSecondRead)
	}
	if f.nomad.trustReads[0] != 2 {
		t.Fatalf("the job reached Nomad after %d trust reads, want 2", f.nomad.trustReads[0])
	}
}

// The second trust read comes after the staged tree's last revalidation, so
// nothing but the register follows it (red-team item R127-6). A file added to
// the run's staging folder while EGS answers is therefore not seen by this
// Submit; added before the revalidation, it refuses the Submit (the
// staging-custody tests). The revalidation is a local check, and the tree
// stays open to the same change between the register and the start of the
// task.
func TestSubmitReadsTrustTheSecondTimeAfterTheStagedTreeIsRevalidated(t *testing.T) {
	f := newTrustRecheckFixture(t)
	f.egs.observe(func() {
		if f.egs.count() != 2 {
			return
		}
		entries, err := os.ReadDir(f.stagingRoot)
		if err != nil || len(entries) != 1 {
			t.Errorf("staging root at the second trust read: %v %v", entries, err)
			return
		}
		extra := filepath.Join(f.stagingRoot, entries[0].Name(), "added-at-the-second-trust-read")
		if err := os.WriteFile(extra, []byte("x"), 0o600); err != nil {
			t.Errorf("add a file to the staged run: %v", err)
		}
	})
	result, err := f.service.Submit(testCallerContext(), f.request)
	if err != nil || !result.Submitted || f.nomad.count() != 1 || f.egs.count() != 2 {
		t.Fatalf("submit: result=%+v err=%+v nomad=%d reads=%d; want the job registered after the revalidation and two trust reads", result, err, f.nomad.count(), f.egs.count())
	}
}

// contextRoundTripper fails a request whose context has ended, before and
// after the inner round trip, as net/http's own transport does; the
// synthetic dependencies here call their handlers inside RoundTrip and would
// otherwise ignore the context.
type contextRoundTripper struct{ next http.RoundTripper }

func (c contextRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	response, err := c.next.RoundTrip(request)
	if err == nil && request.Context().Err() != nil {
		_ = response.Body.Close()
		return nil, request.Context().Err()
	}
	return response, err
}

// The second trust read belongs to the caller's request like every other
// dependency call of a Submit: a caller that goes away while EGS answers it
// ends the read, and ES registers nothing.
func TestSubmitStopsAtTheSecondTrustReadWhenTheCallerLeaves(t *testing.T) {
	f := newTrustRecheckFixture(t)
	f.service.egsClient.client.Transport = contextRoundTripper{next: f.service.egsClient.client.Transport}
	f.service.nomadClient.client.Transport = contextRoundTripper{next: f.service.nomadClient.client.Transport}
	ctx, cancel := context.WithCancel(testCallerContext())
	defer cancel()
	f.egs.observe(func() {
		if f.egs.count() == 2 {
			cancel()
		}
	})
	result, err := f.service.Submit(ctx, f.request)
	f.assertRefusedBeforeNomad(result, err, http.StatusServiceUnavailable, "trust_model_unavailable", "trust model is unavailable")
}

// The job's task meta names the mounts' artifacts, so the revocation
// runbook's step 5 can find runs that use a revoked mount artifact: the
// digests sorted, each once, joined by commas. A run without mounts has no
// such key.
func TestSubmitRecordsTheMountArtifactDigestsInTaskMeta(t *testing.T) {
	// One mount artifact at two targets: its digest is listed once.
	f := newTrustRecheckFixtureMounting(t, "/execution/mounts/config", "/execution/mounts/again")
	result, err := f.service.Submit(testCallerContext(), f.request)
	if err != nil || !result.Submitted || f.nomad.count() != 1 {
		t.Fatalf("submit with two mounts of one artifact: result=%+v err=%+v nomad=%d", result, err, f.nomad.count())
	}
	meta := f.nomad.metas[0]
	if got := meta[nomadTaskMetaMountArtifactDigestsKey]; got != f.mount.discovery.Artifact.ArtifactDigest {
		t.Fatalf("task meta %s = %v, want the mount's digest once", nomadTaskMetaMountArtifactDigestsKey, got)
	}
	if meta["artifact_digest"] != f.artifact.discovery.Artifact.ArtifactDigest || meta["run_id"] != result.RunID {
		t.Fatalf("task meta run_id/artifact_digest = %v/%v", meta["run_id"], meta["artifact_digest"])
	}

	low, high := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("f", 64)
	if got := mountArtifactDigestsMeta([]resolvedMountPlan{{artifactDigest: high}, {artifactDigest: low}, {artifactDigest: high}}); got != low+","+high {
		t.Fatalf("mount digests meta = %q, want %q", got, low+","+high)
	}

	f.request.Invocation.Mounts = nil
	result, err = f.service.Submit(testCallerContext(), f.request)
	if err != nil || !result.Submitted || f.nomad.count() != 2 {
		t.Fatalf("submit without mounts: result=%+v err=%+v nomad=%d", result, err, f.nomad.count())
	}
	if value, present := f.nomad.metas[1][nomadTaskMetaMountArtifactDigestsKey]; present {
		t.Fatalf("a run without mounts has task meta %s = %v", nomadTaskMetaMountArtifactDigestsKey, value)
	}
	if mountArtifactDigestsMeta(nil) != "" {
		t.Fatal("no mounts must give an empty meta value")
	}
}

// The revocation runbook's step 5 prints, for each ES job, the task meta keys
// Submit writes for the main artifact and for the mounts.
func TestRevocationRunbookStep5PrintsTheArtifactKeysSubmitWrites(t *testing.T) {
	runbook := string(mustReadAdmissionRepoSource(t, admissionRepoRoot(t), ".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md"))
	step, _, found := strings.Cut(runbook[strings.Index(runbook, "### 5. "):], "### 6. ")
	if !found {
		t.Fatal("revocation runbook has no step 5 before step 6")
	}
	for _, key := range []string{"run_id", "artifact_digest", nomadTaskMetaMountArtifactDigestsKey} {
		if !strings.Contains(step, `index .Meta "`+key+`"`) {
			t.Fatalf("revocation runbook step 5 does not print task meta %q", key)
		}
	}
	meta := nomadTaskMeta(resolvedNomadJobProjection{runID: "r", artifactDigest: "a", mountArtifactDigests: "m"})
	for _, key := range []string{"run_id", "artifact_digest", nomadTaskMetaMountArtifactDigestsKey} {
		if _, present := meta[key]; !present {
			t.Fatalf("Submit's task meta has no %q", key)
		}
	}
}

// The revocation runbook's two minutes rest on the second trust read being the
// last wait before the register: after it ES waits only for the register
// itself (nomad.timeout_seconds). In Submit's source, the statement before
// the recheck is the staged tree's revalidation, the recheck statement is
// the read and its refusal alone, and the statement after it is the
// register. Another dependency call or wait inserted between them, or folded
// into the recheck statement's init or condition, would add its own timeout
// to that window, and no behaviour test sees it (check 01 of the
// revocation-in-flight repair, Sonnet; check 02 of PR #137, C02-F1).
func TestSubmitRegistersRightAfterTheTrustRecheck(t *testing.T) {
	text := mustReadAdmissionSource(t, "submit.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "submit.go", text, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var body *ast.BlockStmt
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "Submit" && fn.Recv != nil {
			body = fn.Body
		}
	}
	if body == nil {
		t.Fatal("submit.go has no Service.Submit")
	}
	source := func(node ast.Node) string {
		return text[fset.PositionFor(node.Pos(), false).Offset:fset.PositionFor(node.End(), false).Offset]
	}
	at := -1
	for i, statement := range body.List {
		if ifStatement, ok := statement.(*ast.IfStmt); ok && ifStatement.Init != nil &&
			strings.Contains(source(ifStatement.Init), "s.recheckTrustBeforeRegister(") {
			if at != -1 {
				t.Fatal("Submit holds more than one trust recheck")
			}
			at = i
		}
	}
	if at < 1 || at+1 >= len(body.List) {
		t.Fatalf("Submit's trust recheck is at statement %d of %d", at, len(body.List))
	}
	if before := source(body.List[at-1]); !strings.HasPrefix(before, "if err := custody.revalidateBeforeHandoff(ctx); err != nil {") {
		t.Fatalf("the statement before the trust recheck is %q, want the staged tree's revalidation", before)
	}
	recheck := body.List[at].(*ast.IfStmt)
	if got := source(recheck.Init); got != "trustErr := s.recheckTrustBeforeRegister(ctx, resolved.trustSubjects)" {
		t.Fatalf("the trust recheck statement's init is %q, want the read alone", got)
	}
	if got := source(recheck.Cond); got != "trustErr != nil" {
		t.Fatalf("the trust recheck statement's condition is %q, want trustErr != nil", got)
	}
	if recheck.Else != nil || len(recheck.Body.List) != 1 || source(recheck.Body.List[0]) != "return SubmitResult{}, trustErr" {
		t.Fatalf("the trust recheck statement's refusal is %q, want return SubmitResult{}, trustErr", source(recheck.Body))
	}
	if after := source(body.List[at+1]); after != "_, submitErr := s.nomadClient.submitJob(ctx, jobSpec)" {
		t.Fatalf("the statement after the trust recheck is %q, want the Nomad register", after)
	}
}

// The tests the revocation runbook's Test Evidence names for the second trust
// read, the mount digests, step 5's listing and its wait for the workload, the
// Nomad timeout limit and the check of EGS's field names exist where it says.
func TestRevocationRunbookNamesTrustRecheckTestsThatExist(t *testing.T) {
	root := admissionRepoRoot(t)
	runbook := string(mustReadAdmissionRepoSource(t, root, ".runbooks/system/Governed Execution ES Revoke An Artifact Or Signer.md"))
	for _, named := range []struct{ test, file string }{
		{"TestSubmitRecordsTheMountArtifactDigestsInTaskMeta", "es/admission/submit_trust_recheck_test.go"},
		{"TestRevocationRunbookStep5PrintsTheArtifactKeysSubmitWrites", "es/admission/submit_trust_recheck_test.go"},
		{"TestSubmitRegistersRightAfterTheTrustRecheck", "es/admission/submit_trust_recheck_test.go"},
		{"TestRevokeRunbookStep5BlocksListAndStopRunsOnARealNomad", "es/app/revoke_runbook_step5_test.go"},
		{"TestRevokeRunbookStep5WaitsForTheWorkloadNotTheJobStatus", "es/app/revoke_runbook_step5_test.go"},
		{"TestEGSAndNomadTimeoutsTogetherAreAtMostTheRevocationWaitAllows", "es/config/config_test.go"},
		{"TestRevocationRunbookCheckKnowsEGSsFieldNames", "egs/app/revocation_runbook_scripts_test.go"},
	} {
		if !strings.Contains(runbook, "`"+named.test+"`") {
			t.Fatalf("the runbook does not name %s", named.test)
		}
		source := string(mustReadAdmissionRepoSource(t, root, named.file))
		if !strings.Contains(source, "func "+named.test+"(t *testing.T) {") {
			t.Fatalf("%s names %s, which %s does not define", "the revocation runbook", named.test, named.file)
		}
	}
	if !strings.Contains(runbook, "The other tests in `es/admission/submit_trust_recheck_test.go` hold a submit") {
		t.Fatal("the runbook does not name the trust recheck test file")
	}
}

// The second check refuses when it has nothing to check, or when its first
// subject is not the main artifact: Submit always passes the main artifact
// first, so either is a defect.
func TestTrustRecheckRefusesWithoutTheMainArtifact(t *testing.T) {
	f := newTrustRecheckFixture(t)
	main := admittedTrustSubject{artifactDigest: f.artifact.discovery.Artifact.ArtifactDigest, signerKeyID: f.artifact.evidence.Seal.KeyID}
	mount := admittedTrustSubject{artifactDigest: f.mount.discovery.Artifact.ArtifactDigest, signerKeyID: f.mount.evidence.Seal.KeyID, mount: true}
	for _, subjects := range [][]admittedTrustSubject{nil, {}, {mount}, {mount, main}} {
		err := f.service.recheckTrustBeforeRegister(testCallerContext(), subjects)
		assertAdmissionError(t, err, http.StatusInternalServerError, codeSubmissionFailed)
	}
	if reads := f.egs.count(); reads != 0 {
		t.Fatalf("a defective check read the trust model %d times, want 0", reads)
	}
	if err := f.service.recheckTrustBeforeRegister(testCallerContext(), []admittedTrustSubject{main, mount}); err != nil {
		t.Fatalf("the main artifact and a mount under unchanged trust: %+v", err)
	}
}
