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
	return publishRequest(t, PublishRequest{
		ArtifactPayloadB64: base64.StdEncoding.EncodeToString(payload),
		Artifact:           ArtifactInput{ArtifactType: "static-script", IntentDigest: testLabeledDigest("aa")},
		Publication:        PublicationInput{PolicyDecisions: []PolicyDecision{{Rule: "allow", Result: "applied"}}, BuildLogDigest: testLabeledDigest("bb")},
		Admission: AdmissionInput{
			Runtime:    RuntimeInterface{EnvironmentVariables: env, RequiredCapabilities: []string{}},
			Derivation: DerivationInput{DerivationSpecDigest: testLabeledDigest("cc"), OutputID: "runtime"},
			Workload:   WorkloadInput{TargetPlatform: "docker"},
		},
	})
}

// publishRequest publishes request as publishPayload does.
func publishRequest(t *testing.T, request PublishRequest) (*Error, []int64) {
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
	}, request)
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

// The JSON blobs AGS builds from the request's metadata are held to
// arscontract.MaxJSONBlobBytes, the most ES reads of an artifact's evidence,
// and checked before any upload too. The evidence carries every field of
// the request but the payload, so it is the first to pass it: AGS publishes
// evidence of exactly MaxJSONBlobBytes and refuses evidence a byte longer.
func TestPublishRefusesEvidenceLongerThanESReads(t *testing.T) {
	// The evidence grows by one byte for each byte of an environment
	// variable name; measure what the rest of it takes.
	publishErr, uploads := publishPayload(t, []byte("echo ok\n"), []string{"E"})
	if publishErr != nil || len(uploads) != 5 {
		t.Fatalf("a small publish: %+v, uploads %v", publishErr, uploads)
	}
	rest := uploads[1] - 1
	name := strings.Repeat("E", int(arscontract.MaxJSONBlobBytes-rest))

	publishErr, uploads = publishPayload(t, []byte("echo ok\n"), []string{name})
	if publishErr != nil || len(uploads) != 5 || uploads[1] != arscontract.MaxJSONBlobBytes {
		t.Fatalf("evidence of exactly MaxJSONBlobBytes: %+v, uploads %v", publishErr, uploads)
	}
	for _, size := range uploads[2:] {
		if size > arscontract.MaxJSONBlobBytes {
			t.Fatalf("a JSON blob of %d bytes is longer than the evidence's %d", size, arscontract.MaxJSONBlobBytes)
		}
	}

	publishErr, uploads = publishPayload(t, []byte("echo ok\n"), []string{name + "E"})
	want := &Error{
		Status:  http.StatusRequestEntityTooLarge,
		Code:    "request_too_large",
		Message: fmt.Sprintf("the artifact evidence AGS builds from this request is %d bytes, more than the %d bytes AGS publishes of it, the most ES reads of an artifact's evidence or discovery record; publish with a shorter artifact type, output ID, runtime interface and policy decisions", arscontract.MaxJSONBlobBytes+1, arscontract.MaxJSONBlobBytes),
	}
	if publishErr == nil || *publishErr != *want {
		t.Fatalf("evidence one byte over MaxJSONBlobBytes: %+v, want %+v", publishErr, want)
	}
	if len(uploads) != 0 {
		t.Fatalf("a refused publish uploaded %d blobs", len(uploads))
	}
}

// Policy decisions that are empty on the wire are not empty in the evidence:
// each {} of three bytes becomes 24. A publication within MaxMetadataBytes
// made of them is refused for its evidence, and uploads nothing.
func TestPublishRefusesEvidenceThatEmptyPolicyDecisionsMakeLong(t *testing.T) {
	request, decodeErr := DecodeRequest(strings.NewReader(filledRequest(t, "ZWNobyBvawo=", int(MaxMetadataBytes)-len(validArtifact)-len(validAdmission))))
	if decodeErr != nil {
		t.Fatalf("decode: %+v", decodeErr)
	}
	publishErr, uploads := publishRequest(t, request)
	if publishErr == nil || publishErr.Status != http.StatusRequestEntityTooLarge || !strings.HasPrefix(publishErr.Message, "the artifact evidence AGS builds from this request is ") {
		t.Fatalf("empty policy decisions filling MaxMetadataBytes: %+v, want 413 for the evidence", publishErr)
	}
	if len(uploads) != 0 {
		t.Fatalf("a refused publish uploaded %d blobs", len(uploads))
	}
}

// Every JSON blob AGS builds is shorter than the evidence it builds with it,
// whatever request field is long: each field in the manifest, discovery
// record or descriptor (artifact type, runtime interface) is in the evidence
// too, escaped the same way, and the evidence's fixed part is the longest.
// So the check of the evidence against arscontract.MaxJSONBlobBytes is the
// one that refuses; the check of the other three holds the rule for a
// future field that is in them and not in the evidence. An output ID cannot
// be long: it is limited to MaxOutputIDBytes, and a request at that limit
// still keeps the evidence longer than the other JSON blobs.
func TestNoOtherJSONBlobIsLongerThanTheEvidence(t *testing.T) {
	long := strings.Repeat(`a<"\é`, 6<<10)
	base := func() PublishRequest {
		return PublishRequest{
			ArtifactPayloadB64: base64.StdEncoding.EncodeToString([]byte("echo ok\n")),
			Artifact:           ArtifactInput{ArtifactType: "static-script", IntentDigest: testLabeledDigest("aa")},
			Publication:        PublicationInput{PolicyDecisions: []PolicyDecision{{Rule: "allow", Result: "applied"}}, BuildLogDigest: testLabeledDigest("bb")},
			Admission: AdmissionInput{
				Runtime:    RuntimeInterface{EnvironmentVariables: []string{"APP_MODE"}, RequiredCapabilities: []string{}},
				Derivation: DerivationInput{DerivationSpecDigest: testLabeledDigest("cc"), OutputID: "runtime"},
				Workload:   WorkloadInput{TargetPlatform: "docker"},
			},
		}
	}
	for name, lengthen := range map[string]func(*PublishRequest){
		"artifact type":         func(r *PublishRequest) { r.Artifact.ArtifactType = long },
		"environment variables": func(r *PublishRequest) { r.Admission.Runtime.EnvironmentVariables = []string{long} },
		"capabilities":          func(r *PublishRequest) { r.Admission.Runtime.RequiredCapabilities = []string{long} },
		"mount targets":         func(r *PublishRequest) { r.Admission.Runtime.MountTargets = []string{long} },
		"policy decisions":      func(r *PublishRequest) { r.Publication.PolicyDecisions = []PolicyDecision{{Rule: long, Result: long}} },
	} {
		request := base()
		lengthen(&request)
		publishErr, uploads := publishRequest(t, request)
		if publishErr != nil || len(uploads) != 5 {
			t.Fatalf("long %s: %+v, uploads %v", name, publishErr, uploads)
		}
		for i, size := range uploads[2:] {
			if size >= uploads[1] {
				t.Fatalf("long %s: JSON blob %d is %d bytes, not shorter than the evidence's %d", name, i+2, size, uploads[1])
			}
		}
		if uploads[1] < 64<<10 {
			t.Fatalf("long %s: the evidence is only %d bytes; the case shows nothing", name, uploads[1])
		}
	}
	outputIDRequest := base()
	outputIDRequest.Admission.Derivation.OutputID = strings.Repeat("a", 256)
	publishErr, uploads := publishRequest(t, outputIDRequest)
	if publishErr != nil || len(uploads) != 5 {
		t.Fatalf("output ID at its limit: %+v, uploads %v", publishErr, uploads)
	}
	for i, size := range uploads[2:] {
		if size >= uploads[1] {
			t.Fatalf("output ID at its limit: JSON blob %d is %d bytes, not shorter than the evidence's %d", i+2, size, uploads[1])
		}
	}
}
