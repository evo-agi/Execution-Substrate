package api_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"execution-substrate/egs/api"
	"execution-substrate/egs/contract"
)

// EGS's health answer is 200 and says ready only when the server started, the
// secret store signs with the key and the runtime trust validates, naming signer and trust
// model readiness.
func TestEGSHealthReportsReadiness(t *testing.T) {
	started := func() bool { return true }
	notStarted := func() bool { return false }
	validTrust := contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{" signer-b ", "signer-a"}}}
	invalidTrust := contract.RuntimeTrustPolicy{SignerPolicy: contract.SignerPolicy{AllowedSigners: []string{"dup", "dup"}}}
	for _, tc := range []struct {
		name       string
		isStarted  func() bool
		canSign    bool
		trust      contract.RuntimeTrustPolicy
		wantStatus string
		wantReady  bool
		wantSigner string
		wantTrust  string
	}{
		{"ready", started, true, validTrust, "healthy", true, "ready", "loaded"},
		{"server_not_started", notStarted, true, validTrust, "unhealthy", false, "ready", "loaded"},
		{"signer_unavailable", started, false, validTrust, "unhealthy", false, "unavailable", "loaded"},
		{"trust_model_invalid", started, true, invalidTrust, "unhealthy", false, "ready", "missing"},
		{"no_started_check", nil, true, validTrust, "unhealthy", false, "ready", "loaded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := &countingSigner{}
			if !tc.canSign {
				signer.checkErr = errors.New("the store is sealed")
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
