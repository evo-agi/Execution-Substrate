package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	egsapp "execution-substrate/egs/app"
	egsconfig "execution-substrate/egs/config"
	egscontract "execution-substrate/egs/contract"
	esapp "execution-substrate/es/app"
)

// trustPolicyWithAnswerAt returns trust with an extra allowed signer whose
// length makes the longer trust model answer body exactly target bytes.
func trustPolicyWithAnswerAt(t *testing.T, trust egscontract.RuntimeTrustPolicy,
	publication egscontract.PublicationMetadata, keyID string, target int64) egscontract.RuntimeTrustPolicy {
	t.Helper()
	padded := trust
	padded.SignerPolicy.AllowedSigners = append(append([]string(nil), trust.SignerPolicy.AllowedSigners...), "x")
	padded.SignerPolicy.RevokedSigners = append([]string(nil), trust.SignerPolicy.RevokedSigners...)
	padded.ArtifactPolicy.RevokedArtifacts = append([]string(nil), trust.ArtifactPolicy.RevokedArtifacts...)
	v1Bytes, v2Bytes := egscontract.TrustModelResponseLengths(padded, publication, keyID)
	base := max(v1Bytes, v2Bytes)
	if target <= base {
		t.Fatalf("target %d is not above the %d-byte base answer", target, base)
	}
	filler := strings.Repeat("x", int(target-base)+1)
	padded.SignerPolicy.AllowedSigners[len(padded.SignerPolicy.AllowedSigners)-1] = filler
	v1Bytes, v2Bytes = egscontract.TrustModelResponseLengths(padded, publication, keyID)
	if got := max(v1Bytes, v2Bytes); got != target {
		t.Fatalf("measured answer is %d bytes, want %d", got, target)
	}
	return padded
}

// The stated revocation load: 1,000 revoked artifacts, 200 revoked signers
// and 200 publishers of 256-byte names, the longest es/config takes, with the
// trusted keys of an ordinary installation.
func statedRevocationTrustPolicy(ordinaryTrustedKey string) egscontract.RuntimeTrustPolicy {
	revokedArtifacts := make([]string, 0, 1000)
	for index := range 1000 {
		revokedArtifacts = append(revokedArtifacts, fmt.Sprintf("sha256:%064x", index))
	}
	revokedSigners := make([]string, 0, 200)
	allowedSigners := make([]string, 0, 202)
	for index := range 200 {
		revokedSigners = append(revokedSigners, fmt.Sprintf("s%0255d", index))
		allowedSigners = append(allowedSigners, fmt.Sprintf("p%0255d", index))
	}
	allowedSigners = append(allowedSigners, ordinaryTrustedKey, "ags-0123456789abcdef")
	return egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{
			AllowedSigners: allowedSigners,
			RevokedSigners: revokedSigners,
		},
		ArtifactPolicy: egscontract.ArtifactPolicy{
			RevokedArtifacts: revokedArtifacts,
		},
	}
}

// EGS starts and answers the stated revocation load, and ES reads its answer
// at startup and at an admission.
func TestESReadsTheStatedRevocationLoad(t *testing.T) {
	var policy egscontract.RuntimeTrustPolicy
	stack := startStack(t, stackOptions{EGSConfig: func(cfg *egsconfig.Config) {
		policy = statedRevocationTrustPolicy(cfg.RuntimeTrust.SignerPolicy.AllowedSigners[0])
		cfg.RuntimeTrust = policy
	}})
	v1Bytes, v2Bytes := egscontract.TrustModelResponseLengths(policy, stack.egsConfig.Publication, stack.egsConfig.Signer.KeyID)
	length := max(v1Bytes, v2Bytes)
	if length > egscontract.MaxTrustModelResponseBytes*3/4 {
		t.Fatalf("the stated load measures %d bytes, over three quarters of the %d-byte limit", length, egscontract.MaxTrustModelResponseBytes)
	}
	clientTLS := stack.fixture.clientTLSConfigForServer(t, stack.fixture.egsServerName, "service/execution", false)
	response := doJSONRequest(t, stack.egs.Addr(), http.MethodGet, "/v1/trust-model", clientTLS, nil)
	v1Body := mustReadBody(t, response.Body)
	if closeErr := response.Body.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if int64(len(v1Body)) != v1Bytes {
		t.Fatalf("v1 body is %d bytes, measured %d", len(v1Body), v1Bytes)
	}
	const nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	response = doJSONRequest(t, stack.egs.Addr(), http.MethodGet, egscontract.NoncedTrustModelPath+"?nonce="+nonce, clientTLS, nil)
	v2Body := mustReadBody(t, response.Body)
	if closeErr := response.Body.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if int64(len(v2Body)) != v2Bytes {
		t.Fatalf("v2 body is %d bytes, measured %d", len(v2Body), v2Bytes)
	}
	if !strings.HasPrefix(string(v2Body), `{"trust_model":{"format":"`+egscontract.NoncedTrustModelFormat+`"`) {
		t.Fatalf("v2 raw body has another shape: %.200s", v2Body)
	}
	if !esReady(t, stack) {
		t.Fatal("ES is not ready after reading the stated load")
	}
	assertPrepareSuccess(t, stack)
}

// EGS starts and answers a trust model exactly at MaxTrustModelResponseBytes,
// and ES reads it at startup and at an admission; one byte over is refused
// by EGS and by ES.
func TestESReadsATrustModelAnswerExactlyAtTheLimit(t *testing.T) {
	stack := startStack(t, stackOptions{EGSConfig: func(cfg *egsconfig.Config) {
		cfg.RuntimeTrust = trustPolicyWithAnswerAt(t, cfg.RuntimeTrust, cfg.Publication, cfg.Signer.KeyID,
			egscontract.MaxTrustModelResponseBytes)
	}})
	v1Bytes, v2Bytes := egscontract.TrustModelResponseLengths(stack.egsConfig.RuntimeTrust,
		stack.egsConfig.Publication, stack.egsConfig.Signer.KeyID)
	if max(v1Bytes, v2Bytes) != egscontract.MaxTrustModelResponseBytes {
		t.Fatalf("measured answers are %d and %d bytes, want the longer at %d", v1Bytes, v2Bytes, egscontract.MaxTrustModelResponseBytes)
	}
	clientTLS := stack.fixture.clientTLSConfigForServer(t, stack.fixture.egsServerName, "service/execution", false)
	response := doJSONRequest(t, stack.egs.Addr(), http.MethodGet, "/v1/trust-model", clientTLS, nil)
	v1Body := mustReadBody(t, response.Body)
	if closeErr := response.Body.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if int64(len(v1Body)) != v1Bytes || int64(len(v1Body)) != egscontract.MaxTrustModelResponseBytes {
		t.Fatalf("v1 body is %d bytes, measured %d, limit %d", len(v1Body), v1Bytes, egscontract.MaxTrustModelResponseBytes)
	}
	const nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	response = doJSONRequest(t, stack.egs.Addr(), http.MethodGet, egscontract.NoncedTrustModelPath+"?nonce="+nonce, clientTLS, nil)
	v2Body := mustReadBody(t, response.Body)
	if closeErr := response.Body.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if int64(len(v2Body)) != v2Bytes || int64(len(v2Body)) > egscontract.MaxTrustModelResponseBytes {
		t.Fatalf("v2 body is %d bytes, measured %d, limit %d", len(v2Body), v2Bytes, egscontract.MaxTrustModelResponseBytes)
	}
	if !esReady(t, stack) {
		t.Fatal("ES is not ready after reading the answer at the limit")
	}
	assertPrepareSuccess(t, stack)
}

// ES asks EGS for the trust model at each admission, so a revocation an
// operator adds to EGS's configuration applies once EGS restarts, while the
// same ES process keeps running (.docs/system_overview/contracts.md, section
// 8). These tests run the real ARS, EGS and ES, and restart only EGS.
func TestPrepareAppliesAnEGSRevocationWithoutAnESRestart(t *testing.T) {
	stack := startStack(t, stackOptions{EGSPort: reserveTCPPort(t)})
	es := stack.es
	assertPrepareSuccess(t, stack)
	if !esReady(t, stack) {
		t.Fatal("ES is not ready while EGS serves its trust model")
	}

	// The runbook's revocation: the artifact in revoked_artifacts and
	// update_revision raised by one, then EGS restarted.
	stack.restartEGS(t, func(cfg *egsconfig.Config) {
		cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = []string{stack.artifactDigest}
		cfg.Publication.UpdateRevision++
	})
	assertPrepareError(t, stack, http.StatusForbidden, codeArtifactRevoked)

	// EGS down: every admission is refused, and ES is not ready.
	stack.stopEGS(t)
	assertPrepareError(t, stack, http.StatusServiceUnavailable, codeTrustModelUnavailable)
	if esReady(t, stack) {
		t.Fatal("ES is ready while EGS is down")
	}

	// EGS restored from the older configuration, without the revocation:
	// its sequence is older than the one this ES used, so ES refuses.
	stack.restartEGS(t, func(cfg *egsconfig.Config) {
		cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = []string{}
		cfg.Publication.UpdateRevision--
	})
	assertPrepareError(t, stack, http.StatusServiceUnavailable, codeTrustModelUnavailable)
	if esReady(t, stack) {
		t.Fatal("ES is ready while EGS serves an older trust sequence")
	}

	// The revocation removed by hand without raising update_revision: other
	// lists under the sequence ES used, so ES refuses.
	stack.restartEGS(t, func(cfg *egsconfig.Config) { cfg.Publication.UpdateRevision++ })
	assertPrepareError(t, stack, http.StatusServiceUnavailable, codeTrustModelUnavailable)

	// The runbook's undo: removed, and update_revision raised again.
	stack.restartEGS(t, func(cfg *egsconfig.Config) { cfg.Publication.UpdateRevision++ })
	assertPrepareSuccess(t, stack)
	if !esReady(t, stack) {
		t.Fatal("ES is not ready after EGS serves a newer trust model")
	}
	if stack.es != es || !es.Started() {
		t.Fatal("the test restarted ES")
	}
}

// RS-2, from red-team probe A-10 (ES #127): EGS restored to the
// configuration it had before a revocation, lists and update_revision as
// they were. The running ES refuses it, and so does an ES restarted after
// that, because the sequence of the revocation is ES's trust floor in the
// installation database (.docs/system_overview/contracts.md, section 8,
// "Trust floor"). ES starts again once EGS serves a sequence above the
// floor, and the revocation still applies.
func TestARestartedESRefusesAnEGSRolledBackBelowItsTrustFloor(t *testing.T) {
	stack := startStack(t, stackOptions{EGSPort: reserveTCPPort(t)})
	assertPrepareSuccess(t, stack)
	stack.restartEGS(t, func(cfg *egsconfig.Config) {
		cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = []string{stack.artifactDigest}
		cfg.Publication.UpdateRevision++
	})
	assertPrepareError(t, stack, http.StatusForbidden, codeArtifactRevoked)
	revoked := stack.egsConfig.Publication.UpdateRevision

	// The older egs.json is put back.
	stack.restartEGS(t, func(cfg *egsconfig.Config) {
		cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = []string{}
		cfg.Publication.UpdateRevision--
	})
	assertPrepareError(t, stack, http.StatusServiceUnavailable, codeTrustModelUnavailable)
	if esReady(t, stack) {
		t.Fatal("the running ES is ready under the older sequence")
	}

	// ES restarts (an upgrade, a reboot, a crash) and does not start.
	stack.stopES(t)
	es, err := esapp.New(stack.esConfig)
	if err != nil {
		t.Fatalf("build es app: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	want := fmt.Sprintf("EGS served trust sequence %d, older than sequence %d, ES's trust floor", revoked-1, revoked)
	if _, err := es.Start(ctx); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("the restarted ES under the rolled-back EGS: %v, want a refusal with %q", err, want)
	}
	if err := es.Close(); err != nil {
		t.Fatal(err)
	}

	// Control: EGS serves the revocation under a sequence above the floor,
	// and the restarted ES starts and still refuses the revoked artifact.
	stack.restartEGS(t, func(cfg *egsconfig.Config) {
		cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = []string{stack.artifactDigest}
		cfg.Publication.UpdateRevision = revoked + 1
	})
	stack.startES(t)
	assertPrepareError(t, stack, http.StatusForbidden, codeArtifactRevoked)
}

const codeTrustModelUnavailable = "trust_model_unavailable"

// An EGS that accepts the connection and never answers. ES gives the trust
// read at most four fifths of its HTTP write timeout, so its refusal reaches
// the caller before the write timeout closes the connection. The first row
// uses the shipped values (write and EGS timeout 5 s); the others change the
// write timeout, or the read timeout alone, so that a limit taken from the
// read timeout, or a limit that holds only at 5 s, fails.
//
// Before ES answers, it stores the refusal in the record of admission
// decisions, which syncs the disk several times. All of that has to fit into
// the last fifth of the write timeout. So no row has a shorter write timeout
// than 4 s: with 1 s, a slow disk decided the row and not ES's limit.
// TestTheTrustReadEndsAtFourFifthsOfTheWriteTimeout (es/admission) holds the
// limit itself for shorter write timeouts too.
func TestAHungEGSStillGivesTheCallerTheRefusal(t *testing.T) {
	for _, row := range []struct {
		name               string
		write, read        int
		shippedWriteAndEGS bool
	}{
		{name: "shipped write 5s read 5s", write: 0, read: 0, shippedWriteAndEGS: true},
		{name: "write 4s read 5s", write: 4, read: 5},
		{name: "write 5s read 2s", write: 5, read: 2},
	} {
		t.Run(row.name, func(t *testing.T) {
			stack := startStack(t, stackOptions{EGSPort: reserveTCPPort(t), WriteTimeoutSeconds: row.write, ReadTimeoutSeconds: row.read})
			write := stack.esConfig.HTTP.WriteTimeoutSeconds
			if row.shippedWriteAndEGS && (write != 5 || stack.esConfig.HTTP.ReadTimeoutSeconds != 5 || stack.esConfig.Dependencies.ExecutionGovernance.TimeoutSeconds != 5) {
				t.Fatalf("control: the stack no longer uses the shipped timeouts: write %d s, read %d s, EGS %d s",
					write, stack.esConfig.HTTP.ReadTimeoutSeconds, stack.esConfig.Dependencies.ExecutionGovernance.TimeoutSeconds)
			}
			if !row.shippedWriteAndEGS && (write != row.write || stack.esConfig.HTTP.ReadTimeoutSeconds != row.read || stack.esConfig.Dependencies.ExecutionGovernance.TimeoutSeconds < write) {
				t.Fatalf("control: write %d s, read %d s, EGS %d s; want write %d s, read %d s and an EGS timeout of at least the write timeout",
					write, stack.esConfig.HTTP.ReadTimeoutSeconds, stack.esConfig.Dependencies.ExecutionGovernance.TimeoutSeconds, row.write, row.read)
			}
			assertPrepareSuccess(t, stack)
			hangStackEGS(t, stack)

			client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: stack.fixture.clientTLSConfig(t, "operator/local", false)}}
			type answer struct {
				status int
				body   []byte
				err    error
				took   time.Duration
			}
			ask := func(method, path string, body []byte) answer {
				request, err := http.NewRequest(method, "https://"+stack.es.Addr()+path, bytes.NewReader(body))
				if err != nil {
					return answer{err: err}
				}
				if body != nil {
					request.Header.Set("Content-Type", "application/json")
				}
				started := time.Now()
				response, err := client.Do(request)
				if err != nil {
					return answer{err: err, took: time.Since(started)}
				}
				defer response.Body.Close()
				read, err := io.ReadAll(response.Body)
				return answer{status: response.StatusCode, body: read, err: err, took: time.Since(started)}
			}
			prepareBody := buildPrepareRequestBody(t, stack)
			prepared, health := make(chan answer, 1), make(chan answer, 1)
			go func() { prepared <- ask(http.MethodPost, "/v1/executions:prepare", prepareBody) }()
			go func() { health <- ask(http.MethodGet, "/health", nil) }()

			p := <-prepared
			var refusal struct {
				Code string `json:"code"`
			}
			if p.err != nil || p.status != http.StatusServiceUnavailable || json.Unmarshal(p.body, &refusal) != nil || refusal.Code != codeTrustModelUnavailable {
				t.Fatalf("prepare while EGS hangs: after %v status %d body %s err %v; want 503 %s", p.took, p.status, p.body, p.err, codeTrustModelUnavailable)
			}
			h := <-health
			var readiness struct {
				Ready                bool `json:"ready"`
				AdditionalProperties struct {
					Readiness struct {
						TrustModel string `json:"trust_model"`
					} `json:"readiness"`
				} `json:"additional_properties"`
			}
			if h.err != nil || h.status != http.StatusOK || json.Unmarshal(h.body, &readiness) != nil ||
				readiness.Ready || readiness.AdditionalProperties.Readiness.TrustModel != "missing" {
				t.Fatalf("health while EGS hangs: after %v status %d body %s err %v; want 200, not ready, trust_model missing", h.took, h.status, h.body, h.err)
			}
			limit := time.Duration(write) * time.Second
			for name, took := range map[string]time.Duration{"prepare": p.took, "health": h.took} {
				if took < limit*4/5-100*time.Millisecond || took >= limit {
					t.Fatalf("%s while EGS hangs answered after %v; want the trust read's limit of %v, inside the %v write timeout", name, took, limit*4/5, limit)
				}
			}
		})
	}
}

// hangStackEGS stops the stack's EGS and listens at its address with a
// server that accepts each connection and never answers.
func hangStackEGS(t *testing.T, stack *testStack) {
	t.Helper()
	address := stack.egs.Addr()
	stack.stopEGS(t)
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("listen at EGS's address: %v", err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			_ = conn.Close()
		}
	})
}

// stopEGS shuts the stack's EGS down.
func (s *testStack) stopEGS(t *testing.T) {
	t.Helper()
	if !s.egsRunning {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.egs.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown egs: %v", err)
	}
	s.egsRunning = false
}

// stopES shuts the stack's ES down, as an ES that stops does: its
// installation database stays in the stack's state folder.
func (s *testStack) stopES(t *testing.T) {
	t.Helper()
	if !s.esRunning {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.es.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown es: %v", err)
	}
	s.esRunning = false
}

// startES starts a new ES with the stack's ES configuration, as ES starts
// again after a stop, over the same installation database.
func (s *testStack) startES(t *testing.T) {
	t.Helper()
	es, err := esapp.New(s.esConfig)
	if err != nil {
		t.Fatalf("build es app: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := es.Start(ctx); err != nil {
		_ = es.Close()
		t.Fatalf("start es app: %v", err)
	}
	s.es, s.esRunning = es, true
	waitForHealthy(t, es.Addr(), s.fixture.clientTLSConfig(t, "operator/local", false))
}

// restartEGS stops the stack's EGS and starts a new one at the same address
// with the last configuration changed by change, as an operator does after
// editing egs.json. The stack must have been started with an EGSPort.
func (s *testStack) restartEGS(t *testing.T, change func(*egsconfig.Config)) {
	t.Helper()
	if s.egsConfig.HTTP.Port == 0 {
		t.Fatal("restartEGS needs a stack started with an EGSPort")
	}
	s.stopEGS(t)
	cfg := s.egsConfig
	cfg.RuntimeTrust.SignerPolicy.AllowedSigners = append([]string(nil), cfg.RuntimeTrust.SignerPolicy.AllowedSigners...)
	cfg.RuntimeTrust.SignerPolicy.RevokedSigners = append([]string(nil), cfg.RuntimeTrust.SignerPolicy.RevokedSigners...)
	cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = append([]string(nil), cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts...)
	change(&cfg)
	egs, err := egsapp.New(cfg)
	if err != nil {
		t.Fatalf("build egs app: %v", err)
	}
	s.egs, s.egsConfig = egs, cfg
	startService(t, egs.Start, egs.Addr, s.fixture.clientTLSConfigForServer(t, s.fixture.egsServerName, "service/execution", false))
	s.egsRunning = true
}

// esReady reports ES's readiness from its health route.
func esReady(t *testing.T, stack *testStack) bool {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: stack.fixture.clientTLSConfig(t, "operator/local", false)}}
	response, err := client.Get("https://" + stack.es.Addr() + "/health")
	if err != nil {
		t.Fatalf("ES health: %v", err)
	}
	defer response.Body.Close()
	var payload struct {
		Ready                bool `json:"ready"`
		AdditionalProperties struct {
			Readiness struct {
				TrustModel string `json:"trust_model"`
			} `json:"readiness"`
		} `json:"additional_properties"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("ES health: status %d, decode %v", response.StatusCode, err)
	}
	if want := map[bool]string{true: "loaded", false: "missing"}[payload.Ready]; payload.AdditionalProperties.Readiness.TrustModel != want {
		t.Fatalf("ES health: ready %v with trust_model %q", payload.Ready, payload.AdditionalProperties.Readiness.TrustModel)
	}
	return payload.Ready
}
