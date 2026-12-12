package publish

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"execution-substrate/ags/sign"
	arscontract "execution-substrate/ars/contract"
)

// publishPayload publishes payload with environment variable names env to a
// registry that accepts everything, and returns the publish error and the
// sizes of the blobs the registry received, in order.
func publishPayload(t *testing.T, payload []byte, env []string) (*Error, []int64) {
	t.Helper()
	var mu sync.Mutex
	var uploads []int64
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/v1/artifacts:register" {
			w.WriteHeader(http.StatusCreated)
			return
		}
		uploads = append(uploads, r.ContentLength)
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(registry.Close)

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sign.NewEd25519Signer("ags-blob-limit-signer", hex.EncodeToString(privateKey), hex.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	baseURL, err := url.Parse(registry.URL)
	if err != nil {
		t.Fatal(err)
	}
	service := Service{arsClient: &dependencyClient{baseURL: baseURL, client: registry.Client()}, signer: signer}
	_, publishErr := service.Publish(context.Background(), CallerIdentity{
		Path:     "user/claude",
		SPIFFEID: "spiffe://execution.internal/user/claude",
	}, PublishRequest{
		ArtifactPayloadB64: base64.StdEncoding.EncodeToString(payload),
		Artifact:           ArtifactInput{ArtifactType: "static-script", IntentDigest: testLabeledDigest("aa")},
		Publication:        PublicationInput{PolicyDecisions: []PolicyDecision{{Rule: "allow", Result: "applied"}}, BuildLogDigest: testLabeledDigest("bb")},
		Admission: AdmissionInput{
			Runtime:    RuntimeInterface{EnvironmentVariables: env, RequiredCapabilities: []string{}},
			Derivation: DerivationInput{DerivationSpecDigest: testLabeledDigest("cc"), OutputID: "runtime"},
			Workload:   WorkloadInput{TargetPlatform: "docker"},
		},
	})
	mu.Lock()
	defer mu.Unlock()
	return publishErr, append([]int64(nil), uploads...)
}

// AGS uploads a payload of up to arscontract.MaxBlobBytes, the most the
// artifact registry stores as one blob, and refuses a longer one with 413
// request_too_large before it uploads anything, so a refused publish leaves
// no blob behind.
func TestPublishRefusesAPayloadLongerThanTheRegistryStores(t *testing.T) {
	publishErr, uploads := publishPayload(t, make([]byte, arscontract.MaxBlobBytes), []string{})
	if publishErr != nil || len(uploads) != 5 || uploads[0] != arscontract.MaxBlobBytes {
		t.Fatalf("a payload of exactly MaxBlobBytes: %+v, uploads %v", publishErr, uploads)
	}

	publishErr, uploads = publishPayload(t, make([]byte, arscontract.MaxBlobBytes+1), []string{})
	want := &Error{
		Status:  http.StatusRequestEntityTooLarge,
		Code:    "request_too_large",
		Message: fmt.Sprintf("the artifact payload is %d bytes, more than the %d bytes the artifact registry stores as one blob; publish a smaller payload", arscontract.MaxBlobBytes+1, arscontract.MaxBlobBytes),
	}
	if publishErr == nil || *publishErr != *want {
		t.Fatalf("a payload one byte over MaxBlobBytes: %+v, want %+v", publishErr, want)
	}
	if len(uploads) != 0 {
		t.Fatalf("a refused publish uploaded %d blobs", len(uploads))
	}
}

// The other blobs AGS builds from the request's metadata are held to the
// same limit, and checked before any upload too. The evidence carries every
// field of the request but the payload, so it is the first to pass it.
func TestPublishRefusesMetadataWhoseEvidenceIsLongerThanTheRegistryStores(t *testing.T) {
	name := strings.Repeat("E", 1<<20)
	env := make([]string, 0, 33)
	for i := 0; i < 33; i++ {
		env = append(env, fmt.Sprintf("%s%02d", name, i))
	}
	publishErr, uploads := publishPayload(t, []byte("echo ok\n"), env)
	if publishErr == nil || publishErr.Status != http.StatusRequestEntityTooLarge || publishErr.Code != "request_too_large" {
		t.Fatalf("oversize evidence: %+v, want 413 request_too_large", publishErr)
	}
	prefix := "the artifact evidence AGS builds from this request is "
	suffix := fmt.Sprintf(" bytes, more than the %d bytes the artifact registry stores as one blob; publish with a shorter artifact type, output ID, runtime interface and policy decisions", arscontract.MaxBlobBytes)
	if !strings.HasPrefix(publishErr.Message, prefix) || !strings.HasSuffix(publishErr.Message, suffix) {
		t.Fatalf("oversize evidence: message %q", publishErr.Message)
	}
	if len(uploads) != 0 {
		t.Fatalf("a refused publish uploaded %d blobs", len(uploads))
	}

	// With two names fewer the evidence fits: the limit refused it, not the list.
	publishErr, uploads = publishPayload(t, []byte("echo ok\n"), env[:31])
	if publishErr != nil || len(uploads) != 5 {
		t.Fatalf("evidence within MaxBlobBytes: %+v, uploads %v", publishErr, uploads)
	}
}
