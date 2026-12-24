package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"execution-substrate/ags/api"
	"execution-substrate/ags/publish"
)

// AGS's health answer is 200 and says ready only when the server started, the
// signer is ready and the artifact registry is healthy, naming each part.
func TestAGSHealthReportsReadinessAndDependencies(t *testing.T) {
	started := func() bool { return true }
	notStarted := func() bool { return false }
	for _, tc := range []struct {
		name         string
		isStarted    func() bool
		signerReady  bool
		registryOK   bool
		wantStatus   string
		wantReady    bool
		wantStarted  string
		wantSigner   string
		wantRegistry string
		wantBody     string
	}{
		{"ready", started, true, true, "healthy", true, "started", "initialized", "healthy",
			"{\"status\":\"healthy\",\"ready\":true,\"service\":\"artifact-governance\",\"additional_properties\":{\"dependencies\":{\"artifact_registry\":\"healthy\"},\"readiness\":{\"server_started\":\"started\",\"signer\":\"initialized\"}}}\n"},
		{"server_not_started", notStarted, true, true, "unhealthy", false, "not_started", "initialized", "healthy", ""},
		{"signer_missing", started, false, true, "unhealthy", false, "started", "missing", "healthy", ""},
		{"registry_unhealthy", started, true, false, "unhealthy", false, "started", "initialized", "unhealthy", ""},
		{"no_started_check", nil, true, true, "unhealthy", false, "not_started", "initialized", "healthy", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publisher := &recordingPublisher{snapshot: publish.HealthSnapshot{
				ArtifactRegistryHealthy: tc.registryOK,
				SignerReady:             tc.signerReady,
			}}
			handler := api.NewServer(publisher, testBootstrapIssuer, nil, tc.isStarted).Handler()
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))
			var got api.HealthResponse
			if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
				t.Fatalf("health answer %q: %v", recorder.Body.String(), err)
			}
			want := api.HealthResponse{
				Status:  tc.wantStatus,
				Ready:   tc.wantReady,
				Service: "artifact-governance",
				AdditionalProperties: api.HealthAdditionalProperties{
					Dependencies: api.HealthDependencies{ArtifactRegistry: tc.wantRegistry},
					Readiness:    api.HealthReadiness{ServerStarted: tc.wantStarted, Signer: tc.wantSigner},
				},
			}
			if recorder.Code != http.StatusOK || got != want {
				t.Fatalf("health answered %d %+v, want 200 %+v", recorder.Code, got, want)
			}
			if tc.wantBody != "" && recorder.Body.String() != tc.wantBody {
				t.Fatalf("health body %q, want %q", recorder.Body.String(), tc.wantBody)
			}
		})
	}
}
