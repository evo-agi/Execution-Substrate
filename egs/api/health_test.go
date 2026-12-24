package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"execution-substrate/egs/api"
	"execution-substrate/egs/contract"
	"execution-substrate/egs/sign"
)

// EGS's health answer is 200 and says ready only when the server started, the
// signer is present and the runtime trust validates, naming signer and trust
// model readiness.
func TestEGSHealthReportsReadiness(t *testing.T) {
	started := func() bool { return true }
	notStarted := func() bool { return false }
	validTrust := contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{" signer-b ", "signer-a"}}}
	invalidTrust := contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{"dup", "dup"}}}
	for _, tc := range []struct {
		name       string
		isStarted  func() bool
		hasSigner  bool
		trust      contract.RuntimeTrustPolicy
		wantStatus string
		wantReady  bool
		wantSigner string
		wantTrust  string
	}{
		{"ready", started, true, validTrust, "healthy", true, "initialized", "loaded"},
		{"server_not_started", notStarted, true, validTrust, "unhealthy", false, "initialized", "loaded"},
		{"signer_missing", started, false, validTrust, "unhealthy", false, "missing", "loaded"},
		{"trust_model_invalid", started, true, invalidTrust, "unhealthy", false, "initialized", "missing"},
		{"no_started_check", nil, true, validTrust, "unhealthy", false, "initialized", "loaded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var signer sign.Signer
			if tc.hasSigner {
				signer = &countingSigner{}
			}
			handler := api.NewServer(tc.trust, contract.PublicationMetadata{}, signer, testBootstrapIssuer, tc.isStarted).Handler()
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))
			var got api.HealthResponse
			if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
				t.Fatalf("health answer %q: %v", recorder.Body.String(), err)
			}
			want := api.HealthResponse{
				Status:  tc.wantStatus,
				Ready:   tc.wantReady,
				Service: "execution-governance",
				AdditionalProperties: api.HealthAdditionalProperties{
					Readiness: api.HealthReadiness{Signer: tc.wantSigner, TrustModel: tc.wantTrust},
				},
			}
			if recorder.Code != http.StatusOK || got != want {
				t.Fatalf("health answered %d %+v, want 200 %+v", recorder.Code, got, want)
			}
		})
	}
}
