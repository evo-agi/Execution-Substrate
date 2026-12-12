package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	egsapp "execution-substrate/egs/app"
	egsconfig "execution-substrate/egs/config"
)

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

const codeTrustModelUnavailable = "trust_model_unavailable"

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
