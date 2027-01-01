package app_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"execution-substrate/egs/app"
	"execution-substrate/egs/config"
	"execution-substrate/egs/contract"
)

// The revocation runbook (.runbooks/system/Governed Execution ES Revoke An
// Artifact Or Signer.md) says EGS refuses to start on a bad revocation entry or
// an unknown field, and names what its journal shows. cmd/egs/main.go starts
// with config.Load and then app.New, so both must refuse.
func TestEGSRefusesToStartOnEntriesTheRevocationRunbookWarnsAbout(t *testing.T) {
	t.Parallel()

	fixture := newTLSFixture(t)
	cases := []struct {
		name   string
		change func(cfg *config.Config)
		want   string
	}{
		{"unlabeled digest", func(cfg *config.Config) {
			cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = []string{strings.Repeat("a", 64)}
		}, `runtime_trust.artifact_policy.revoked_artifacts must contain labeled sha256 digests in lower-case hex (sha256: and 64 lower-case hex characters); got "` + strings.Repeat("a", 64) + `"`},
		{"upper-case digest", func(cfg *config.Config) {
			cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = []string{"sha256:" + strings.Repeat("A", 64)}
		}, `runtime_trust.artifact_policy.revoked_artifacts must contain labeled sha256 digests in lower-case hex (sha256: and 64 lower-case hex characters); got "sha256:` + strings.Repeat("A", 64) + `"`},
		{"duplicate revoked signer", func(cfg *config.Config) {
			cfg.RuntimeTrust.SignerPolicy.RevokedSigners = []string{"k1", "k1"}
		}, "runtime_trust.signer_policy.revoked_signers cannot contain duplicate values"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := buildConfig(fixture)
			tc.change(&cfg)
			if _, err := config.Load(writeConfig(t, cfg)); err == nil || err.Error() != tc.want {
				t.Fatalf("config.Load() = %v, want %q", err, tc.want)
			}
			if _, err := app.New(cfg); err == nil || err.Error() != tc.want {
				t.Fatalf("app.New() = %v, want %q", err, tc.want)
			}
		})
	}

	t.Run("unknown field", func(t *testing.T) {
		payload, err := json.Marshal(buildConfig(fixture))
		if err != nil {
			t.Fatalf("marshal config: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(payload, &doc); err != nil {
			t.Fatalf("unmarshal config: %v", err)
		}
		doc["runtime_trust"].(map[string]any)["revoked_keys"] = []string{"k1"}
		payload, err = json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal config: %v", err)
		}
		path := filepath.Join(t.TempDir(), "egs.json")
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		if _, err := config.Load(path); err == nil || !strings.HasPrefix(err.Error(), `decode config: json: unknown field "revoked_keys"`) {
			t.Fatalf("config.Load() = %v, want an unknown-field decode error", err)
		}
	})
}

// configAtTrustModelAnswerLength returns cfg with an extra allowed signer
// whose length makes the longer trust model answer body exactly target bytes.
func configAtTrustModelAnswerLength(t *testing.T, cfg config.Config, target int64) config.Config {
	t.Helper()
	cfg.RuntimeTrust.SignerPolicy.AllowedSigners = append(append([]string(nil), cfg.RuntimeTrust.SignerPolicy.AllowedSigners...), "x")
	cfg.RuntimeTrust.SignerPolicy.RevokedSigners = append([]string(nil), cfg.RuntimeTrust.SignerPolicy.RevokedSigners...)
	cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts = append([]string(nil), cfg.RuntimeTrust.ArtifactPolicy.RevokedArtifacts...)
	v1Bytes, v2Bytes := contract.TrustModelResponseLengths(cfg.RuntimeTrust, cfg.Publication, cfg.Signer.KeyID)
	base := max(v1Bytes, v2Bytes)
	if target <= base {
		t.Fatalf("target %d is not above the %d-byte base answer", target, base)
	}
	filler := strings.Repeat("x", int(target-base)+1)
	cfg.RuntimeTrust.SignerPolicy.AllowedSigners[len(cfg.RuntimeTrust.SignerPolicy.AllowedSigners)-1] = filler
	v1Bytes, v2Bytes = contract.TrustModelResponseLengths(cfg.RuntimeTrust, cfg.Publication, cfg.Signer.KeyID)
	if got := max(v1Bytes, v2Bytes); got != target {
		t.Fatalf("measured answer is %d bytes, want %d", got, target)
	}
	return cfg
}

// EGS starts with an answer exactly at the limit and sends the measured
// bodies; one byte over the limit it refuses to start, naming both numbers
// and saying that ES reads no longer one.
func TestEGSTrustModelAnswerSizeBoundary(t *testing.T) {
	fixture := newTLSFixture(t)
	atLimit := configAtTrustModelAnswerLength(t, buildConfig(fixture), contract.MaxTrustModelResponseBytes)
	service := StartRulesStartEGS(t, atLimit)
	v1Bytes, v2Bytes := contract.TrustModelResponseLengths(atLimit.RuntimeTrust, atLimit.Publication, atLimit.Signer.KeyID)
	clientTLS := fixture.clientTLSConfig(t, "service/execution", false)
	status, body, err := StartRulesHTTPSRequest(t, service.Addr(), http.MethodGet, "/v1/trust-model", clientTLS)
	if err != nil || status != http.StatusOK || int64(len(body)) != v1Bytes {
		t.Fatalf("v1 answer: status %d length %d error %v, want 200 and %d bytes", status, len(body), err, v1Bytes)
	}
	status, body, err = StartRulesHTTPSRequest(t, service.Addr(), http.MethodGet,
		contract.NoncedTrustModelPath+"?nonce="+testTrustModelNonce, clientTLS)
	if err != nil || status != http.StatusOK || int64(len(body)) != v2Bytes {
		t.Fatalf("v2 answer: status %d length %d error %v, want 200 and %d bytes", status, len(body), err, v2Bytes)
	}
	if max(v1Bytes, v2Bytes) != contract.MaxTrustModelResponseBytes {
		t.Fatalf("measured answers are %d and %d bytes, want the longer at %d", v1Bytes, v2Bytes, contract.MaxTrustModelResponseBytes)
	}

	over := configAtTrustModelAnswerLength(t, buildConfig(fixture), contract.MaxTrustModelResponseBytes+1)
	want := "the trust model answer would be 262145 bytes, longer than the 262144-byte limit; " +
		"ES reads no longer one"
	if _, err := config.Load(writeConfig(t, over)); err == nil || err.Error() != want {
		t.Fatalf("config.Load() one byte over the limit = %v, want %q", err, want)
	}
	_, err = app.New(over)
	if err == nil {
		t.Fatal("app.New() one byte over the limit accepted the config")
	}
	t.Logf("app.New refused one byte over the limit: %v", err)
	if err.Error() != want {
		t.Fatalf("app.New() one byte over the limit = %q, want %q", err, want)
	}
}

const testTrustModelNonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

// EGS writes no warning at three quarters of the limit, and exactly one
// warning line, naming both numbers and the revoked-artifact count, one byte
// over three quarters.
func TestEGSWarnsOnceWhenItsTrustModelAnswerPassesThreeQuartersOfTheLimit(t *testing.T) {
	fixture := newTLSFixture(t)
	clientTLS := fixture.clientTLSConfig(t, "service/execution", false)
	threeQuarters := contract.MaxTrustModelResponseBytes * 3 / 4

	atThreeQuarters := configAtTrustModelAnswerLength(t, buildConfig(fixture), threeQuarters)
	_, finishAt := StartRulesCaptureStderr(t)
	serviceAt := StartRulesStartEGS(t, atThreeQuarters)
	status, _, err := StartRulesHTTPSRequest(t, serviceAt.Addr(), http.MethodGet, "/v1/trust-model", clientTLS)
	if err != nil || status != http.StatusOK {
		t.Fatalf("control request at three quarters: status %d error %v", status, err)
	}
	if logs := finishAt(); strings.Contains(logs, "trust model warning:") {
		t.Fatalf("at three quarters EGS logged a warning: %q", logs)
	}

	over := configAtTrustModelAnswerLength(t, buildConfig(fixture), threeQuarters+1)
	_, finishOver := StartRulesCaptureStderr(t)
	serviceOver := StartRulesStartEGS(t, over)
	status, _, err = StartRulesHTTPSRequest(t, serviceOver.Addr(), http.MethodGet, "/v1/trust-model", clientTLS)
	if err != nil || status != http.StatusOK {
		t.Fatalf("control request over three quarters: status %d error %v", status, err)
	}
	status, _, err = StartRulesHTTPSRequest(t, serviceOver.Addr(), http.MethodGet,
		contract.NoncedTrustModelPath+"?nonce="+testTrustModelNonce, clientTLS)
	if err != nil || status != http.StatusOK {
		t.Fatalf("v2 request over three quarters: status %d error %v", status, err)
	}
	logs := finishOver()
	if got := strings.Count(logs, "trust model warning:"); got != 1 {
		t.Fatalf("one byte over three quarters EGS logged %d warning lines in %q, want 1", got, logs)
	}
	for _, want := range []string{
		"the answer would be 196609 bytes, more than three quarters of the 262144-byte limit",
		"2 revoked artifacts among the entries",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("warning line %q lacks %q", logs, want)
		}
	}
}
