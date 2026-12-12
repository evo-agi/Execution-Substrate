package admission

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
)

// Each admission asks EGS for the trust model with a nonce of its own and
// decides under that answer, so a list EGS serves applies to the next
// admission without an ES restart (.docs/system_overview/contracts.md,
// section 8). These tests drive Prepare against a synthetic EGS whose lists
// and sequence they change between admissions.

type admissionTrustFixture struct {
	t        *testing.T
	service  *Service
	egs      *operationalTrustAuthority
	artifact preparedArtifactFixture
	trust    egscontract.RuntimeTrustPolicy
}

func newAdmissionTrustFixture(t *testing.T) *admissionTrustFixture {
	t.Helper()
	artifact := newPreparedArtifactFixture(t)
	service, _, _ := newAdmissionTestService(t, artifact)
	payload := buildAdmissionPolicyStaticScriptArchive(t, map[string][]byte{
		staticScriptEntrypointName: []byte(benignPolicyFixtureText()),
	})
	artifact = artifact.withPayload(t, payload)
	artifacts := resolvedPlanArtifactHandler(t, artifact, payload, nil)
	service.arsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			writeJSONResponse(t, w, http.StatusOK, map[string]any{"status": "healthy", "ready": true})
			return
		}
		artifacts.ServeHTTP(w, r)
	}))
	service.nomadClient = newResolvedPlanNomadClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("prepare must not call Nomad, got %s %q", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	trust := snapshotRuntimeTrustModel(artifact.trustModel)
	return &admissionTrustFixture{t: t, service: service, egs: attachOperationalTrustAuthority(t, service, trust),
		artifact: artifact, trust: trust}
}

func (f *admissionTrustFixture) prepare() *Error {
	f.t.Helper()
	result, err := f.service.Prepare(testCallerContext(), f.artifact.prepareRequest())
	if err == nil && !result.Success {
		f.t.Fatalf("prepare answered without an error and without success: %+v", result)
	}
	return err
}

func (f *admissionTrustFixture) admitted() {
	f.t.Helper()
	if err := f.prepare(); err != nil {
		f.t.Fatalf("prepare refused: %+v", err)
	}
}

func (f *admissionTrustFixture) refused(status int, code string) {
	f.t.Helper()
	assertAdmissionError(f.t, f.prepare(), status, code)
}

// held is the sequence and the lists the Service holds as the newest.
func (f *admissionTrustFixture) held() (int64, string) {
	f.t.Helper()
	f.service.mu.RLock()
	defer f.service.mu.RUnlock()
	if f.service.trustModel == nil {
		return f.service.trustSequence, ""
	}
	lists, err := f.service.trustModel.CanonicalBytes()
	if err != nil {
		f.t.Fatal(err)
	}
	return f.service.trustSequence, string(lists)
}

func canonicalTrust(t *testing.T, trust egscontract.RuntimeTrustPolicy) string {
	t.Helper()
	lists, err := trust.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	return string(lists)
}

func (f *admissionTrustFixture) revokingArtifact() egscontract.RuntimeTrustPolicy {
	trust := snapshotRuntimeTrustModel(f.trust)
	trust.ArtifactPolicy.RevokedArtifacts = []string{f.artifact.discovery.Artifact.ArtifactDigest}
	return trust
}

func (f *admissionTrustFixture) revokingSigner() egscontract.RuntimeTrustPolicy {
	trust := snapshotRuntimeTrustModel(f.trust)
	trust.SignerPolicy.RevokedSigners = []string{f.artifact.keyID}
	return trust
}

// captureLog sends the standard logger's output to a buffer for the test.
func captureLog(t *testing.T) *strings.Builder {
	t.Helper()
	var logs strings.Builder
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	t.Cleanup(func() {
		log.SetOutput(writer)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
	return &logs
}

func TestAdmissionAppliesTheListsEGSServesNowWithoutARestart(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	f.admitted()

	f.egs.serve(f.revokingArtifact())
	f.refused(http.StatusForbidden, "artifact_revoked")

	f.egs.serve(f.revokingSigner())
	f.refused(http.StatusForbidden, "signer_revoked")

	// Lifting a revocation is a change of the lists too, under a higher
	// sequence, and the next admission applies it.
	f.egs.serve(f.trust)
	f.admitted()
	if sequence, lists := f.held(); sequence != f.egs.current() || lists != canonicalTrust(t, f.trust) {
		t.Fatalf("held sequence %d lists %s, want sequence %d and the served lists", sequence, lists, f.egs.current())
	}
}

func TestEachAdmissionAsksEGSOnce(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	f.egs.reset()
	for want := 1; want <= 3; want++ {
		f.admitted()
		if got := f.egs.count(); got != want {
			t.Fatalf("after %d admissions EGS was asked %d times", want, got)
		}
	}
	// A refused admission asked once too, before anything else refused it.
	f.egs.serve(f.revokingArtifact())
	f.egs.reset()
	f.refused(http.StatusForbidden, "artifact_revoked")
	if got := f.egs.count(); got != 1 {
		t.Fatalf("a refused admission asked EGS %d times, want 1", got)
	}
}

func TestAdmissionRefusesWhenEGSCannotGiveAVerifiedTrustModel(t *testing.T) {
	for name, set := range map[string]func(*operationalTrustAuthority, bool){
		"EGS answers 503":            (*operationalTrustAuthority).failing,
		"EGS signs with another key": (*operationalTrustAuthority).forging,
	} {
		t.Run(name, func(t *testing.T) {
			f := newAdmissionTrustFixture(t)
			f.admitted()
			heldSequence, heldLists := f.held()
			logs := captureLog(t)
			set(f.egs, true)
			f.refused(http.StatusServiceUnavailable, "trust_model_unavailable")
			if !strings.Contains(logs.String(), "es admission: trust model unavailable: ") {
				t.Fatalf("the refusal was not logged: %q", logs.String())
			}
			if sequence, lists := f.held(); sequence != heldSequence || lists != heldLists {
				t.Fatalf("a refused answer moved the newest trust model to sequence %d", sequence)
			}
			// The newest lists stay as they were, and EGS's next good answer
			// admits again.
			set(f.egs, false)
			f.admitted()
		})
	}
	t.Run("no EGS client", func(t *testing.T) {
		f := newAdmissionTrustFixture(t)
		f.service.egsClient = nil
		f.refused(http.StatusServiceUnavailable, "trust_model_unavailable")
	})
}

func TestAdmissionNeverGoesBackToAnOlderTrustSequence(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	f.egs.serveAt(f.trust, 5)
	f.admitted()

	// EGS restored from an older configuration: an older sequence is
	// refused, whatever its lists, and the newest stays as it was.
	logs := captureLog(t)
	for name, trust := range map[string]egscontract.RuntimeTrustPolicy{
		"the same lists":  f.trust,
		"other lists":     f.revokingArtifact(),
		"lists it lifted": f.revokingSigner(),
	} {
		f.egs.serveAt(trust, 4)
		f.refused(http.StatusServiceUnavailable, "trust_model_unavailable")
		if sequence, lists := f.held(); sequence != 5 || lists != canonicalTrust(t, f.trust) {
			t.Fatalf("%s under sequence 4 moved the newest to sequence %d", name, sequence)
		}
	}
	want := "es admission: trust model unavailable: EGS serves trust sequence 4, older than sequence 5, which this ES already used: " +
		"set EGS's update_revision above 5 and restart EGS\n"
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("log %q does not hold %q", logs.String(), want)
	}

	// The same sequence admits only with the same lists.
	f.egs.serveAt(f.trust, 5)
	f.admitted()
	logs.Reset()
	f.egs.serveAt(f.revokingSigner(), 5)
	f.refused(http.StatusServiceUnavailable, "trust_model_unavailable")
	want = "es admission: trust model unavailable: EGS serves other trust lists under sequence 5, which this ES already used with its own lists: " +
		"raise EGS's update_revision and restart EGS\n"
	if logs.String() != want {
		t.Fatalf("log %q, want %q", logs.String(), want)
	}
	if sequence, lists := f.held(); sequence != 5 || lists != canonicalTrust(t, f.trust) {
		t.Fatalf("other lists under the newest sequence moved the newest to sequence %d", sequence)
	}

	// A higher sequence becomes the newest, here one that revokes the
	// artifact, and an answer under the old newest is then older.
	f.egs.serveAt(f.revokingArtifact(), 6)
	f.refused(http.StatusForbidden, "artifact_revoked")
	f.egs.serveAt(f.trust, 5)
	f.refused(http.StatusServiceUnavailable, "trust_model_unavailable")
	if sequence, lists := f.held(); sequence != 6 || lists != canonicalTrust(t, f.revokingArtifact()) {
		t.Fatalf("held sequence %d lists %s after sequence 6", sequence, lists)
	}
}

func TestStartupAcceptsWhatEGSServesAndAdmissionsMoveOnFromIt(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	f.service.trustModel, f.service.trustSequence = nil, 0
	f.egs.serveAt(f.trust, 9)
	if err := f.service.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sequence, lists := f.held(); sequence != 9 || lists != canonicalTrust(t, f.trust) {
		t.Fatalf("startup held sequence %d lists %s", sequence, lists)
	}
	f.egs.serveAt(f.trust, 8)
	f.refused(http.StatusServiceUnavailable, "trust_model_unavailable")

	t.Run("a startup EGS cannot serve fails", func(t *testing.T) {
		g := newAdmissionTrustFixture(t)
		g.service.trustModel, g.service.trustSequence = nil, 0
		g.egs.failing(true)
		if err := g.service.Initialize(context.Background()); err == nil {
			t.Fatal("startup succeeded without a trust model")
		}
		if sequence, lists := g.held(); sequence != 0 || lists != "" {
			t.Fatalf("a failed startup holds sequence %d", sequence)
		}
	})
}

// The newest sequence lives in memory. A restarted ES accepts whatever
// sequence EGS serves first, an older one too, because no floor is kept
// across restarts on this path yet (backlog RS-2: the floor comes when the
// store opens at startup). This test pins that limit: when a restarted ES
// starts refusing here, it fails with LIMIT CHANGED, and the docs that name
// the limit must change with it.
func TestTrustSequenceLimitARestartedESAcceptsAnOlderSequence(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	f.egs.serveAt(f.revokingArtifact(), 6)
	f.refused(http.StatusForbidden, "artifact_revoked")

	restarted := newAdmissionTrustFixture(t)
	restarted.egs.serveAt(restarted.trust, 5)
	if err := restarted.service.Initialize(context.Background()); err != nil {
		t.Fatalf("LIMIT CHANGED: a restarted ES refused an older sequence at startup: %v", err)
	}
	if err := restarted.prepare(); err != nil {
		t.Fatalf("LIMIT CHANGED: a restarted ES refused an admission under an older sequence: %+v", err)
	}
}

func TestHealthReportsWhetherAnAdmissionCouldGetATrustModelNow(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	health := func() bool {
		t.Helper()
		return f.service.Health(context.Background()).TrustModelLoaded
	}
	if !health() {
		t.Fatal("health reports no trust model while EGS serves one")
	}
	logs := captureLog(t)
	f.egs.failing(true)
	if health() {
		t.Fatal("health reports a trust model while EGS answers 503")
	}
	if want := "es health: trust model unavailable: fetch trust model v2: unexpected status 503\n"; logs.String() != want {
		t.Fatalf("health logged %q, want %q", logs.String(), want)
	}
	f.egs.failing(false)
	sequence := f.egs.current()
	f.egs.serveAt(f.trust, sequence+1)
	if !health() {
		t.Fatal("health reports no trust model under a higher sequence")
	}
	f.egs.serveAt(f.trust, sequence)
	if health() {
		t.Fatal("health reports a trust model under an older sequence")
	}
	f.egs.serveAt(f.revokingArtifact(), sequence+1)
	if health() {
		t.Fatal("health reports a trust model with other lists under the newest sequence")
	}
}

// Admissions that run while EGS's sequence rises never move the newest
// trust model back: each answer is compared under Service.mu with the newest
// at that moment.
func TestConcurrentAdmissionsNeverMoveTheNewestTrustBack(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	_ = captureLog(t)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var seen sync.Map
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			last := int64(0)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := f.service.currentTrustModel(context.Background()); err == nil {
					f.service.mu.RLock()
					now := f.service.trustSequence
					f.service.mu.RUnlock()
					if now < last {
						seen.Store("back", now)
					}
					last = now
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		f.egs.serveAt(f.trust, f.egs.current()+1)
	}
	close(stop)
	wg.Wait()
	if back, ok := seen.Load("back"); ok {
		t.Fatalf("the newest sequence moved back to %v", back)
	}
	f.admitted()
	if sequence, _ := f.held(); sequence != f.egs.current() {
		t.Fatalf("held sequence %d, EGS serves %d", sequence, f.egs.current())
	}
}

// acceptTrustModel refuses, and keeps what it holds, when either list cannot
// be encoded: lists that pass EGS's rules always can, so this guards only a
// state no answer produces.
func TestAcceptTrustModelRefusesListsItCannotEncode(t *testing.T) {
	valid := egscontract.RuntimeTrustPolicy{SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"signer"}}}
	duplicated := egscontract.RuntimeTrustPolicy{SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"signer", "signer"}}}
	for name, c := range map[string]struct {
		held, served egscontract.RuntimeTrustPolicy
	}{
		"the lists it holds": {held: duplicated, served: valid},
		"the lists served":   {held: valid, served: duplicated},
		"both":               {held: duplicated, served: duplicated},
	} {
		t.Run(name, func(t *testing.T) {
			held := snapshotRuntimeTrustModel(c.held)
			s := &Service{trustModel: &held, trustSequence: 4}
			if err := s.acceptTrustModel(c.served, 4); err == nil {
				t.Fatal("accepted lists it cannot encode under the sequence it holds")
			}
			if s.trustModel != &held || s.trustSequence != 4 {
				t.Fatal("a refused answer changed what the Service holds")
			}
		})
	}
}

// A caller that goes away ends the trust read: an admission, a health check
// and a startup whose context ends while EGS hangs return at once, without
// waiting for the EGS client's timeout.
func TestATrustReadEndsWhenItsCallerGoesAway(t *testing.T) {
	for name, call := range map[string]func(*admissionTrustFixture, context.Context) error{
		"prepare": func(f *admissionTrustFixture, ctx context.Context) error {
			_, err := f.service.Prepare(ctx, f.artifact.prepareRequest())
			if err == nil || err.Status != http.StatusServiceUnavailable || err.Code != "trust_model_unavailable" {
				return fmt.Errorf("prepare: %+v", err)
			}
			return nil
		},
		"health": func(f *admissionTrustFixture, ctx context.Context) error {
			if f.service.Health(ctx).TrustModelLoaded {
				return errors.New("health reports a trust model while EGS hangs")
			}
			return nil
		},
		"startup": func(f *admissionTrustFixture, ctx context.Context) error {
			f.service.trustModel, f.service.trustSequence = nil, 0
			if err := f.service.Initialize(ctx); err == nil {
				return errors.New("startup succeeded while EGS hangs")
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAdmissionTrustFixture(t)
			_ = captureLog(t)
			// A real HTTP EGS that answers nothing until the test ends: the
			// synthetic EGS answers in the caller's goroutine, where no
			// context can end its wait.
			release := make(chan struct{})
			hung := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(hung.Close)
			t.Cleanup(func() { close(release) })
			base, err := url.Parse(hung.URL)
			if err != nil {
				t.Fatal(err)
			}
			f.service.egsClient = &dependencyClient{baseURL: base, client: &http.Client{Timeout: 5 * time.Second}}
			// A write timeout as ES runs with, longer than the EGS timeout, so
			// only the caller can end the read early.
			f.service.cfg.HTTP.WriteTimeoutSeconds = 30
			ctx, cancel := context.WithTimeout(testCallerContext(), 100*time.Millisecond)
			defer cancel()
			started := time.Now()
			if err := call(f, ctx); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(started); took > 2*time.Second {
				t.Fatalf("returned %v after its caller went away; the trust read did not end with the caller", took)
			}
		})
	}
}

// A revocation of a mount's artifact that EGS starts serving applies to the
// next Submit, as a revocation of the main artifact does: the mounts are
// checked under the lists of the admission's own trust read. (From check 01
// of this change.) The mount here is signed by the main artifact's key, so a
// signer revocation refuses the main artifact first and has no row of its own.
func TestARevocationOfAMountArtifactAppliesAtTheNextSubmit(t *testing.T) {
	fixture, signed := signedStaticScriptFixture(t)
	fixture = fixture.withMountTargets(t, "/execution/mounts/config")
	archive := mustRuntimeMountArchiveBytes(t, runtimeMountArchiveEntry{name: "config.txt", body: []byte("mount"), typeflag: '0', mode: 0o644})
	mount := fixture.withPayload(t, archive)
	if mount.discovery.Artifact.ArtifactDigest == fixture.discovery.Artifact.ArtifactDigest {
		t.Fatal("control: the mount must be another artifact")
	}
	service, stagingRoot, _ := newAdmissionTestService(t, fixture)
	egs := attachOperationalTrustAuthority(t, service, fixture.trustModel)
	service.admissionPolicyEvaluator = payloadBlindAdmissionPolicy{}
	service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, fixture, signed).withMount(mount, archive))
	nomad := &nomadRegistrationLog{}
	service.nomadClient = newCountingNomadClient(t, nomad)
	request := fixture.prepareRequest()
	request.Mode = ExecutionModeAsync
	request.Invocation.Mounts = []RuntimeMount{{
		Source:     MountSource{ArtifactDigest: mount.discovery.Artifact.ArtifactDigest},
		TargetPath: "/execution/mounts/config",
		ReadOnly:   true,
	}}
	result, err := service.Submit(testCallerContext(), request)
	if err != nil || !result.Submitted || nomad.count() != 1 {
		t.Fatalf("control: submit with the mount: result=%+v err=%+v nomad=%d", result, err, nomad.count())
	}
	assertFileContent(t, stagingRoot+"/"+result.RunID+"/"+executionMountsStageDirName+"/00/contents/config.txt", "mount")

	revoked := snapshotRuntimeTrustModel(fixture.trustModel)
	revoked.ArtifactPolicy.RevokedArtifacts = []string{mount.discovery.Artifact.ArtifactDigest}
	egs.serve(revoked)
	result, err = service.Submit(testCallerContext(), request)
	assertAdmissionError(t, err, http.StatusConflict, codeMountArtifactInvalid)
	if err.Message != "artifact is revoked by the TrustModel" || result.Submitted || result.RunID != "" || nomad.count() != 1 {
		t.Fatalf("submit after EGS revoked the mount's artifact: result=%+v err=%+v nomad=%d", result, err, nomad.count())
	}
}
