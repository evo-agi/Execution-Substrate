package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
	"execution-substrate/internal/callerauth/callerauthtest"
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
	want := "es admission: trust model unavailable: EGS served trust sequence 4, older than sequence 5, ES's trust floor; " +
		"if this line repeats, EGS runs an older egs.json: put its newest lists back, set update_revision above 5 and restart EGS\n"
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("log %q does not hold %q", logs.String(), want)
	}

	// The same sequence admits only with the same lists.
	f.egs.serveAt(f.trust, 5)
	f.admitted()
	logs.Reset()
	f.egs.serveAt(f.revokingSigner(), 5)
	f.refused(http.StatusServiceUnavailable, "trust_model_unavailable")
	want = "es admission: trust model unavailable: EGS serves other trust lists under sequence 5, the sequence of ES's trust floor, which ES accepted with other lists: " +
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
	startFresh(f.service)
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
		startFresh(g.service)
		g.egs.failing(true)
		if err := g.service.Initialize(context.Background()); err == nil {
			t.Fatal("startup succeeded without a trust model")
		}
		if sequence, lists := g.held(); sequence != 0 || lists != "" {
			t.Fatalf("a failed startup holds sequence %d", sequence)
		}
	})
}

// A restarted ES of the same installation does not go back to older
// trust: the installation database keeps the highest sequence the first
// process saw, so a startup under an older sequence is refused, the floor's
// own sequence needs the lists stored with it, and only a higher sequence
// starts. (This replaces the limit test of the in-memory floor; backlog
// RS-2, reliable-submit wiring PR 7a.)
func TestARestartedESStartsOnlyAtOrAboveItsTrustFloor(t *testing.T) {
	ctx := context.Background()
	dir := newTestStateDir(t)
	f := newAdmissionTrustFixture(t)
	attachTrustFloor(t, f.service, dir)
	f.egs.serveAt(f.revokingArtifact(), 6)
	f.refused(http.StatusForbidden, "artifact_revoked")
	stopped(t, f.service)

	restarted := newAdmissionTrustFixture(t)
	startFresh(restarted.service)
	attachTrustFloor(t, restarted.service, dir)
	for _, step := range []struct {
		trust egscontract.RuntimeTrustPolicy
		seq   int64
		want  string
	}{
		{restarted.trust, 5, "EGS served trust sequence 5, older than sequence 6, ES's trust floor"},
		{restarted.trust, 6, "EGS serves other trust lists under sequence 6, the sequence of ES's trust floor"},
	} {
		restarted.egs.serveAt(step.trust, step.seq)
		if err := restarted.service.Initialize(ctx); err == nil || !strings.Contains(err.Error(), step.want) {
			t.Fatalf("a restarted ES under sequence %d: %v, want %q", step.seq, err, step.want)
		}
		if restarted.service.trustModelVerified || restarted.service.trustModel != nil {
			t.Fatalf("a refused startup under sequence %d left trust verified", step.seq)
		}
	}
	restarted.egs.serveAt(restarted.trust, 7)
	if err := restarted.service.Initialize(ctx); err != nil {
		t.Fatalf("control: a restarted ES under a higher sequence: %v", err)
	}
	if sequence, lists := restarted.held(); sequence != 7 || lists != canonicalTrust(t, restarted.trust) || !restarted.service.trustModelVerified {
		t.Fatalf("a restarted ES under sequence 7 holds sequence %d", sequence)
	}
	if err := restarted.prepare(); err != nil {
		t.Fatalf("control: an admission after the restart: %+v", err)
	}
}

// Whoever answers at EGS's address cannot shape the lines that say why ES got
// no trust model.
func TestAnotherServerAtTheAddressOfEGSCannotShapeESsLog(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	const serverName = "egs.test"
	f.service.egsClient = &dependencyClient{
		dependencyName: "execution-governance",
		baseURL:        &url.URL{Scheme: "https", Host: callerauthtest.ServeCertificateNaming(t, serverName, callerauthtest.ForgingName())},
		client: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool(), ServerName: serverName},
		}},
	}
	for name, row := range map[string]struct {
		ask    func()
		prefix string
	}{
		"admission": {func() { f.refused(http.StatusServiceUnavailable, "trust_model_unavailable") }, "es admission: "},
		"submit": {func() {
			refusal := f.service.recheckTrustBeforeRegister(context.Background(), []admittedTrustSubject{{}})
			assertAdmissionError(t, refusal, http.StatusServiceUnavailable, "trust_model_unavailable")
		}, "es admission: "},
		"health": {func() { f.service.Health(context.Background()) }, "es health: "},
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureLog(t)
			row.ask()
			callerauthtest.CheckRefusalLine(t, logs.String(), row.prefix+"trust model unavailable: ", "fetch trust model v2: ")
		})
	}
}

// The same holds for what the answer says: ES has not checked its signature
// when it finds that it cannot read it.
func TestAnAnswerThatESCannotReadCannotShapeItsLog(t *testing.T) {
	forging, err := json.Marshal(callerauthtest.ForgingName())
	if err != nil {
		t.Fatal(err)
	}
	for name, row := range map[string]struct{ answer, want string }{
		"field name": {`{` + string(forging) + `:1}`, "decode trust model v2: json: unknown field "},
		"number":     {`{"trust_model":{"sequence":1` + strings.Repeat("0", 48<<10) + `}}`, "decode trust model v2: json: cannot unmarshal number 1000"},
		"digest": {`{"trust_model":{"format":"` + egscontract.NoncedTrustModelFormat + `","nonce":"NONCE","sequence":1,"runtime_trust":{"signer_policy":{"allowed_signers":["a"],"revoked_signers":[]},"artifact_policy":{"revoked_artifacts":[` + string(forging) + `]}}}}`,
			"validate trust model v2: runtime_trust.artifact_policy.revoked_artifacts"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAdmissionTrustFixture(t)
			f.service.egsClient = newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, strings.Replace(row.answer, "NONCE", r.URL.Query().Get(egscontract.NoncedTrustModelNonceParameter), 1))
			}))
			f.service.egsClient.client.Timeout = 10 * time.Second
			logs := captureLog(t)
			if f.service.Health(context.Background()).TrustModelLoaded {
				t.Fatal("health reports a trust model from an answer that ES cannot read")
			}
			line, rest, _ := strings.Cut(logs.String(), "\n")
			if rest != "" || !strings.HasPrefix(line, "es health: trust model unavailable: "+row.want) {
				t.Fatalf("logged %.600q, want one line that begins with the reason %q", logs.String(), row.want)
			}
			if len(line) > 8<<10 || strings.ContainsFunc(line, func(character rune) bool { return character < ' ' || character > '~' }) {
				t.Fatalf("logged %d bytes, want one short line of printable ASCII: %.600q", len(line), line)
			}
		})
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
			// The floor names lists by their digest, so held lists that cannot
			// be encoded stand for a floor that names other lists.
			s := &Service{trustModel: &held, trustModelSequence: 4, trustSequence: 4, trustListsKnown: true}
			if err := s.acceptTrustModel(context.Background(), c.served, 4); err == nil {
				t.Fatal("accepted lists it cannot encode under the sequence it holds")
			}
			if s.trustModel != &held || s.trustSequence != 4 {
				t.Fatal("a refused answer changed what the Service holds")
			}
		})
	}
}

// egsAnswer is what a hung EGS sends before it stops answering.
type egsAnswer int

const (
	egsSendsNothing egsAnswer = iota
	egsSendsHeadersOnly
	egsDripsABody
)

// hangEGS puts a real HTTP EGS behind the fixture's Service that never
// finishes its answer until the test ends, with the given client timeout, and
// returns the record of the deadlines the client's requests carried. The
// synthetic EGS cannot hang this way: it answers in the caller's goroutine,
// where no context can end its wait.
func hangEGS(t *testing.T, f *admissionTrustFixture, clientTimeout time.Duration, answer egsAnswer) *sentDeadlines {
	t.Helper()
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answer != egsSendsNothing {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}
		if answer == egsDripsABody {
			_, _ = w.Write([]byte("{"))
			w.(http.Flusher).Flush()
			tick := time.NewTicker(50 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-release:
					return
				case <-r.Context().Done():
					return
				case <-tick.C:
					if _, err := w.Write([]byte(" ")); err != nil {
						return
					}
					w.(http.Flusher).Flush()
				}
			}
		}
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
	sent := &sentDeadlines{next: hung.Client().Transport}
	f.service.egsClient = &dependencyClient{baseURL: base, client: &http.Client{Timeout: clientTimeout, Transport: sent}}
	return sent
}

// sentDeadlines records, for each request the EGS client sends, the time its
// context had left when it was sent: the limit of that trust read, which
// http.Client also applies to the request's context when its own timeout is
// shorter. A request without a deadline is recorded as -1.
type sentDeadlines struct {
	next http.RoundTripper
	mu   sync.Mutex
	left []time.Duration
}

func (d *sentDeadlines) RoundTrip(r *http.Request) (*http.Response, error) {
	left := time.Duration(-1)
	if deadline, ok := r.Context().Deadline(); ok {
		left = time.Until(deadline)
	}
	d.mu.Lock()
	d.left = append(d.left, left)
	d.mu.Unlock()
	return d.next.RoundTrip(r)
}

func (d *sentDeadlines) recorded() []time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]time.Duration(nil), d.left...)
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
			startFresh(f.service)
			if err := f.service.Initialize(ctx); err == nil {
				return errors.New("startup succeeded while EGS hangs")
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAdmissionTrustFixture(t)
			_ = captureLog(t)
			hangEGS(t, f, 5*time.Second, egsSendsNothing)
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

// The trust read of each Prepare, each Submit and each health check ends at
// the EGS client timeout or four fifths of http.write_timeout_seconds,
// whichever is shorter (.docs/system_overview/contracts.md, section 8), for
// any write timeout, and also while EGS sends a status but no body, or drips
// a body. Submit shares Prepare's read (prepareAdmission). A write timeout of
// zero sets no limit. The read timeout differs from the write timeout in
// every row, so a bound taken from the wrong setting fails. The deadline the
// EGS request carried pins the bound itself; the time the call took shows
// that the bound ends it. (From check 02.)
func TestTheTrustReadEndsAtFourFifthsOfTheWriteTimeout(t *testing.T) {
	_ = captureLog(t)
	for _, row := range []struct {
		name          string
		writeSeconds  int
		clientTimeout time.Duration
		answer        egsAnswer
		want          time.Duration
	}{
		{"write 1 s", 1, 10 * time.Second, egsSendsNothing, 800 * time.Millisecond},
		{"write 2 s", 2, 10 * time.Second, egsSendsNothing, 1600 * time.Millisecond},
		{"write 5 s", 5, 10 * time.Second, egsSendsNothing, 4 * time.Second},
		{"write 5 s, EGS sends headers only", 5, 10 * time.Second, egsSendsHeadersOnly, 4 * time.Second},
		{"write 5 s, EGS drips a body", 5, 10 * time.Second, egsDripsABody, 4 * time.Second},
		{"write 30 s, EGS timeout 1 s is shorter", 30, time.Second, egsSendsNothing, time.Second},
		{"write 1 s, EGS timeout 500 ms is shorter", 1, 500 * time.Millisecond, egsSendsNothing, 500 * time.Millisecond},
		{"write 0 sets no limit, EGS timeout 1.5 s", 0, 1500 * time.Millisecond, egsSendsNothing, 1500 * time.Millisecond},
	} {
		for _, call := range []string{"prepare", "health"} {
			t.Run(row.name+"/"+call, func(t *testing.T) {
				t.Parallel()
				f := newAdmissionTrustFixture(t)
				sent := hangEGS(t, f, row.clientTimeout, row.answer)
				f.service.cfg.HTTP.WriteTimeoutSeconds = row.writeSeconds
				f.service.cfg.HTTP.ReadTimeoutSeconds = row.writeSeconds + 7
				sequence, lists := f.held()
				started := time.Now()
				switch call {
				case "prepare":
					assertAdmissionError(t, f.prepare(), http.StatusServiceUnavailable, "trust_model_unavailable")
				case "health":
					if f.service.Health(context.Background()).TrustModelLoaded {
						t.Fatal("health reports a trust model while EGS hangs")
					}
				}
				// The time left when the request was sent is at most the
				// bound, and less only by the moments the call spent before
				// sending it.
				if left := sent.recorded(); len(left) != 1 || left[0] > row.want || left[0] < row.want-100*time.Millisecond {
					t.Fatalf("the EGS request carried a deadline %v away (one request each), want %v", left, row.want)
				}
				// A deadline never fires early; 400 ms covers a loaded runner.
				if took := time.Since(started); took < row.want-20*time.Millisecond || took > row.want+400*time.Millisecond {
					t.Fatalf("the trust read ended after %v, want %v", took, row.want)
				}
				if heldSequence, heldLists := f.held(); heldSequence != sequence || heldLists != lists {
					t.Fatal("a trust read that ended at its bound changed what the Service holds")
				}
			})
		}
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
