package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"execution-substrate/ags/api"
	"execution-substrate/ags/publish"
	"execution-substrate/internal/callerauth/callerauthtest"
)

// A publish the service refuses gets the service's status, message and code,
// and one answer only.
func TestAGSPublishAnswersAServiceRefusal(t *testing.T) {
	refusal := &publish.Error{Status: http.StatusConflict, Code: "publish_conflict", Message: "artifact already exists"}
	publisher := &recordingPublisher{publishErr: refusal}
	server := api.NewServer(publisher, testBootstrapIssuer, []string{"operator/local"}, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("operator/local")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodPost, "/v1/artifacts:publish", "{}", state)

	var answer api.ErrorResponse
	if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
		t.Fatalf("answer %q: %v", response.Body.String(), err)
	}
	want := api.ErrorResponse{Success: false, Error: refusal.Message, Code: refusal.Code}
	if response.Code != refusal.Status || answer != want || publisher.count() != 1 {
		t.Fatalf("service refusal answered %d %+v with %d publish call(s), want %d %+v", response.Code, answer, publisher.count(), refusal.Status, want)
	}
}

// A publish the service accepts gets 200 and the service's result unchanged.
func TestAGSPublishAnswersTheServiceResult(t *testing.T) {
	want := publish.PublishResult{
		Published:        true,
		ArtifactDigest:   "sha256:artifact",
		DiscoveryDigest:  "sha256:discovery",
		DescriptorDigest: "sha256:descriptor",
		EvidenceDigest:   "sha256:evidence",
		ManifestDigest:   "sha256:manifest",
		PayloadDigest:    "sha256:payload",
	}
	publisher := &recordingPublisher{result: want}
	server := api.NewServer(publisher, testBootstrapIssuer, []string{"operator/local"}, func() bool { return true })
	state := callerauthtest.State(callerauthtest.Certificate(t, callerauthtest.RuntimeIssuer, callerauthtest.SPIFFEID("operator/local")))
	response := callerauthtest.Serve(t, server.Handler(), http.MethodPost, "/v1/artifacts:publish", "{}", state)

	var got publish.PublishResult
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatalf("answer %q: %v", response.Body.String(), err)
	}
	if response.Code != http.StatusOK || got != want || publisher.count() != 1 {
		t.Fatalf("published result answered %d %+v with %d publish call(s), want 200 %+v", response.Code, got, publisher.count(), want)
	}
}
