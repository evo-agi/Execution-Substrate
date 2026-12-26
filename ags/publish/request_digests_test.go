package publish

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

type recordingTestSigner struct {
	calls atomic.Int32
}

func (s *recordingTestSigner) Check(context.Context) error { return nil }

func (s *recordingTestSigner) SignDetached(context.Context, []byte) (string, error) {
	s.calls.Add(1)
	return base64.StdEncoding.EncodeToString(make([]byte, 64)), nil
}

func (s *recordingTestSigner) Algorithm() string { return "ed25519" }
func (s *recordingTestSigner) KeyID() string     { return "ags-test-signer" }

func digestValidationRequest() PublishRequest {
	return PublishRequest{
		ArtifactPayloadB64: base64.StdEncoding.EncodeToString([]byte("artifact payload bytes")),
		Artifact:           ArtifactInput{ArtifactType: "static-script", IntentDigest: testLabeledDigest("aa")},
		Publication:        PublicationInput{PolicyDecisions: []PolicyDecision{{Rule: "allow", Result: "applied"}}, BuildLogDigest: testLabeledDigest("bb")},
		Admission: AdmissionInput{
			Runtime:    RuntimeInterface{EnvironmentVariables: []string{"APP_MODE"}},
			Derivation: DerivationInput{DerivationSpecDigest: testLabeledDigest("cc"), OutputID: "runtime"},
			Workload:   WorkloadInput{TargetPlatform: "docker"},
		},
	}
}

// AGS accepts a labeled SHA-256 digest in each request digest field only in
// the exact form: "sha256:" and 64 lower-case hex digits, with nothing before
// or after. Upper-case hex digits, a blank before it, a blank after it or a
// line end after it are refused with the same status, code and message as
// another malformed digest in that field, before AGS signs anything or
// contacts ARS, so nothing is read, stored or started for the refused request.
func TestPublishRefusesPaddedDigests(t *testing.T) {
	var registryRequests atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		registryRequests.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(registry.Close)
	baseURL, err := url.Parse(registry.URL)
	if err != nil {
		t.Fatal(err)
	}
	signer := &recordingTestSigner{}
	service := Service{
		arsClient: &dependencyClient{baseURL: baseURL, client: registry.Client()},
		signer:    signer,
	}
	caller := CallerIdentity{Path: "operator/local", SPIFFEID: "spiffe://execution.internal/operator/local"}

	result, publishErr := service.Publish(context.Background(), caller, digestValidationRequest())
	if publishErr != nil || !result.Published || registryRequests.Load() == 0 || signer.calls.Load() != 1 {
		t.Fatalf("control: the fixture's own request was not published: result=%+v err=%+v registry requests=%d signer calls=%d", result, publishErr, registryRequests.Load(), signer.calls.Load())
	}

	fields := []struct {
		name    string
		digest  string
		set     func(*PublishRequest, string)
		message string
	}{
		{"artifact.intent_digest", testLabeledDigest("aa"), func(r *PublishRequest, v string) { r.Artifact.IntentDigest = v }, "artifact.intent_digest must be a labeled sha256 digest"},
		{"publication.build_log_digest", testLabeledDigest("bb"), func(r *PublishRequest, v string) { r.Publication.BuildLogDigest = v }, "publication.build_log_digest must be a labeled sha256 digest"},
		{"admission.derivation.derivation_spec_digest", testLabeledDigest("cc"), func(r *PublishRequest, v string) { r.Admission.Derivation.DerivationSpecDigest = v }, "admission.derivation.derivation_spec_digest must be a labeled sha256 digest"},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			malformed := digestValidationRequest()
			field.set(&malformed, "sha256:not-a-digest")
			registryRequests.Store(0)
			signer.calls.Store(0)
			_, wantErr := service.Publish(context.Background(), caller, malformed)
			if wantErr == nil || wantErr.Status != http.StatusBadRequest || wantErr.Code != codeInvalidRequest || wantErr.Message != field.message {
				t.Fatalf("malformed %s: got %+v, want 400 invalid_request %q", field.name, wantErr, field.message)
			}
			if registryRequests.Load() != 0 || signer.calls.Load() != 0 {
				t.Fatalf("malformed %s had effects: registry requests=%d signer calls=%d", field.name, registryRequests.Load(), signer.calls.Load())
			}
			for variantName, variant := range map[string]string{
				"upper-case hex digits": "sha256:" + strings.ToUpper(strings.TrimPrefix(field.digest, "sha256:")),
				"blank before":          " " + field.digest,
				"blank after":           field.digest + " ",
				"line end after":        field.digest + "\n",
			} {
				t.Run(variantName, func(t *testing.T) {
					registryRequests.Store(0)
					signer.calls.Store(0)
					request := digestValidationRequest()
					field.set(&request, variant)
					_, err := service.Publish(context.Background(), caller, request)
					if err == nil || *err != *wantErr {
						t.Fatalf("%s with %s %q: got %+v, want %+v", field.name, variantName, variant, err, wantErr)
					}
					if registryRequests.Load() != 0 || signer.calls.Load() != 0 {
						t.Fatalf("%s with %s %q had effects: registry requests=%d signer calls=%d", field.name, variantName, variant, registryRequests.Load(), signer.calls.Load())
					}
				})
			}
		})
	}
}
