package publish

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"execution-substrate/ags/sign"
	evidencev1 "execution-substrate/internal/contracts/evidence/v1"
)

// The payload, type and intent every publish in this file sends, so the
// artifact digest is known in advance.
const (
	registrationTestPayload      = "registration conflict payload bytes"
	registrationTestArtifactType = "static-script"
)

// publishAgainstRegistry publishes one artifact to a stand-in registry that
// answers blob uploads with blobStatus and the registration with
// registerStatus and registerBody. It returns the publish error and the
// artifact digest the request derives.
func publishAgainstRegistry(t *testing.T, blobStatus int, registerStatus int, registerBody string) (*Error, string) {
	t.Helper()
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/blobs/"):
			w.WriteHeader(blobStatus)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/artifacts:register":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(registerStatus)
			_, _ = w.Write([]byte(registerBody))
		default:
			t.Errorf("unexpected registry request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer registry.Close()
	return publishToRegistryURL(t, registry.URL, registry.Client())
}

func publishToRegistryURL(t *testing.T, registryURL string, client *http.Client) (*Error, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sign.NewEd25519Signer("ags-artifact-fact-signer", hex.EncodeToString(privateKey), hex.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	baseURL, err := url.Parse(registryURL)
	if err != nil {
		t.Fatal(err)
	}
	intentDigest := testWorkstreamBLabeledDigest("aa")
	identity, err := evidencev1.NewArtifactIdentity(digestBytes([]byte(registrationTestPayload)), registrationTestArtifactType, intentDigest)
	if err != nil {
		t.Fatal(err)
	}
	service := Service{arsClient: &dependencyClient{baseURL: baseURL, client: client}, signer: signer}
	_, publishErr := service.Publish(context.Background(), CallerIdentity{
		Path:     "user/claude",
		SPIFFEID: "spiffe://execution.internal/user/claude",
	}, PublishRequest{
		ArtifactPayloadB64: base64.StdEncoding.EncodeToString([]byte(registrationTestPayload)),
		Artifact:           ArtifactInput{ArtifactType: registrationTestArtifactType, IntentDigest: intentDigest},
		Publication:        PublicationInput{PolicyDecisions: []PolicyDecision{{Rule: "allow", Result: "applied"}}, BuildLogDigest: testWorkstreamBLabeledDigest("bb")},
		Admission: AdmissionInput{
			Runtime:    RuntimeInterface{EnvironmentVariables: []string{}, RequiredCapabilities: []string{}},
			Derivation: DerivationInput{DerivationSpecDigest: testWorkstreamBLabeledDigest("cc"), OutputID: "runtime"},
			Workload:   WorkloadInput{TargetPlatform: "docker"},
		},
	})
	return publishErr, identity.ArtifactDigest
}

// Box run 59 (2026-12-06): the registry already held the artifact from
// another publication and answered the registration with 409; AGS reported
// 503 artifact_registry_unavailable, and the client sent the caller to the
// bring-up readiness check, which cannot help. A conflict is about this
// artifact, so it is a 409 with its own code that names the artifact.
func TestARegistryConflictIsAnArtifactConflictNotAnUnavailableRegistry(t *testing.T) {
	publishErr, artifactDigest := publishAgainstRegistry(t, http.StatusCreated, http.StatusConflict,
		`{"error":"artifact already registered with different digests","artifact_digest":"`+testWorkstreamBLabeledDigest("dd")+`"}`)
	if publishErr == nil {
		t.Fatal("a registration the registry refuses as a conflict must fail the publish")
	}
	if publishErr.Status != http.StatusConflict || publishErr.Code != "artifact_fact_conflict" {
		t.Fatalf("registry conflict = %d %q, want 409 artifact_fact_conflict", publishErr.Status, publishErr.Code)
	}
	if !strings.Contains(publishErr.Message, artifactDigest) {
		t.Fatalf("conflict message must name the artifact digest %s: %q", artifactDigest, publishErr.Message)
	}
	// The message names the digest AGS derived, never one taken from the
	// registry's answer.
	if strings.Contains(publishErr.Message, testWorkstreamBLabeledDigest("dd")) {
		t.Fatalf("conflict message must not repeat the registry's body: %q", publishErr.Message)
	}
	for _, wrong := range []string{"unavailable", "unexpected status"} {
		if strings.Contains(publishErr.Message, wrong) {
			t.Fatalf("conflict message must not read as a registry failure (%q): %q", wrong, publishErr.Message)
		}
	}
}

// Only the registration conflict changes: every other registry answer and a
// registry that does not answer keep 503 artifact_registry_unavailable with
// the message they had before.
func TestOtherRegistryFailuresStayRegistryUnavailable(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable} {
		publishErr, _ := publishAgainstRegistry(t, http.StatusCreated, status, `{"error":"refused"}`)
		if publishErr == nil || publishErr.Status != http.StatusServiceUnavailable || publishErr.Code != codeDependencyError {
			t.Fatalf("registration answered %d: got %+v, want 503 artifact_registry_unavailable", status, publishErr)
		}
		if !strings.HasPrefix(publishErr.Message, "register discovery sha256:") || !strings.Contains(publishErr.Message, `: unexpected status `) || !strings.HasSuffix(publishErr.Message, `body={"error":"refused"}`) {
			t.Fatalf("registration answered %d: message %q lost its earlier shape", status, publishErr.Message)
		}
	}

	// A blob upload the registry refuses with 409 is not a registration
	// conflict: ARS answers it when the bytes do not match the digest.
	publishErr, _ := publishAgainstRegistry(t, http.StatusConflict, http.StatusCreated, `{}`)
	if publishErr == nil || publishErr.Status != http.StatusServiceUnavailable || publishErr.Code != codeDependencyError {
		t.Fatalf("blob upload answered 409: got %+v, want 503 artifact_registry_unavailable", publishErr)
	}

	// A registry that is not there.
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL, client := closed.URL, closed.Client()
	closed.Close()
	publishErr, _ = publishToRegistryURL(t, closedURL, client)
	if publishErr == nil || publishErr.Status != http.StatusServiceUnavailable || publishErr.Code != codeDependencyError {
		t.Fatalf("unreachable registry: got %+v, want 503 artifact_registry_unavailable", publishErr)
	}
}

// The registration error comes from the registry's status alone: a 409
// wrapped in another error still counts, and a plain error never does.
func TestRegistrationErrorReadsTheRegistryStatus(t *testing.T) {
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	conflict := registrationError(digest, &registryStatusError{operation: "register discovery x", status: http.StatusConflict, body: "{}"})
	if conflict.Status != http.StatusConflict || conflict.Code != codeArtifactConflict {
		t.Fatalf("409 = %+v", conflict)
	}
	wrapped := registrationError(digest, wrapError(&registryStatusError{operation: "register discovery x", status: http.StatusConflict}))
	if wrapped.Status != http.StatusConflict {
		t.Fatalf("wrapped 409 = %+v", wrapped)
	}
	plain := registrationError(digest, errString("register discovery x: unexpected status 409 body={}"))
	if plain.Status != http.StatusServiceUnavailable || plain.Code != codeDependencyError {
		t.Fatalf("an error that only says 409 in its text = %+v, want the dependency error", plain)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

type wrappedError struct{ inner error }

func (w wrappedError) Error() string { return "wrapped: " + w.inner.Error() }
func (w wrappedError) Unwrap() error { return w.inner }

func wrapError(inner error) error { return wrappedError{inner: inner} }
