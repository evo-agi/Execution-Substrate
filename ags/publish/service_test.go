package publish

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/ags/config"
	"execution-substrate/ags/sign"
	arscontract "execution-substrate/ars/contract"
	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/observability"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/secretstoretest"
)

// newTestSigner returns a signer with a new key in a store in memory.
func newTestSigner(t *testing.T, keyID string) (ed25519.PublicKey, sign.Signer) {
	t.Helper()
	store := secretstoretest.NewMemory()
	publicKey := store.AddSigningKey("ags-signing-1")
	signer, err := sign.NewStoreSigner(store, keyID, "ags-signing-1", publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey, signer
}

type failingSigner struct{ err error }

func (f failingSigner) Check(context.Context) error                          { return f.err }
func (f failingSigner) SignDetached(context.Context, []byte) (string, error) { return "", f.err }
func (failingSigner) Algorithm() string                                      { return "ed25519" }
func (failingSigner) KeyID() string                                          { return "ags-test-signer" }

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("registry unreachable")
}

type capturedPublish struct {
	result               PublishResult
	uploaded             map[string][]byte
	registerRequest      arscontract.RegisterArtifactRequest
	registerAfterUploads int
	registerContentType  string
	registerCalls        int
	calls                int
}

// publishCaptured publishes request to a stand-in registry and returns what it sent.
func publishCaptured(
	t *testing.T,
	caller CallerIdentity,
	request PublishRequest,
	signer sign.Signer,
	uploadStatus, registerStatus int,
) (capturedPublish, *Error) {
	t.Helper()
	var mu sync.Mutex
	capture := capturedPublish{uploaded: map[string][]byte{}}
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		capture.calls++
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/blobs/"):
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read blob body: %v", err)
			}
			capture.uploaded[strings.TrimPrefix(r.URL.Path, "/v1/blobs/")] = data
			w.WriteHeader(uploadStatus)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/artifacts:register":
			capture.registerCalls++
			capture.registerAfterUploads = len(capture.uploaded)
			capture.registerContentType = r.Header.Get("Content-Type")
			if err := json.NewDecoder(r.Body).Decode(&capture.registerRequest); err != nil {
				t.Errorf("decode register request: %v", err)
			}
			w.WriteHeader(registerStatus)
		default:
			t.Errorf("unexpected registry request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	t.Cleanup(registry.Close)
	if signer == nil {
		_, signer = newTestSigner(t, "ags-test-signer")
	}
	baseURL, err := url.Parse(registry.URL)
	if err != nil {
		t.Fatal(err)
	}
	service := Service{arsClient: &dependencyClient{baseURL: baseURL, client: registry.Client()}, signer: signer}
	result, publishErr := service.Publish(context.Background(), caller, request)
	mu.Lock()
	defer mu.Unlock()
	capture.result = result
	return capture, publishErr
}

// publishWithHandler publishes validPublishRequest to a registry running handler.
func publishWithHandler(t *testing.T, handler http.Handler) (PublishResult, *Error) {
	t.Helper()
	registry := httptest.NewServer(handler)
	t.Cleanup(registry.Close)
	_, signer := newTestSigner(t, "ags-test-signer")
	baseURL, err := url.Parse(registry.URL)
	if err != nil {
		t.Fatal(err)
	}
	service := Service{arsClient: &dependencyClient{baseURL: baseURL, client: registry.Client()}, signer: signer}
	return service.Publish(context.Background(), operatorTestCaller(), validPublishRequest())
}

func operatorTestCaller() CallerIdentity {
	return CallerIdentity{Path: "operator/local", SPIFFEID: "spiffe://execution.internal/operator/local"}
}

func validPublishRequest() PublishRequest {
	request, err := DecodeRequest(strings.NewReader(validRequest("ZWNobyBvawo=")))
	if err != nil {
		panic(err)
	}
	return request
}

// A request must carry its fields and a caller a path and a principal.
func TestPublishRefusesInvalidRequestsAndCallers(t *testing.T) {
	base := validPublishRequest()
	validDigest := "sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name string
		edit func(*PublishRequest)
		want string
	}{
		{"invalid payload base64", func(r *PublishRequest) { r.ArtifactPayloadB64 = "not base64!" }, "artifact_payload_b64 must be valid base64"},
		{"blank artifact type", func(r *PublishRequest) { r.Artifact.ArtifactType = "   " }, "artifact.artifact_type is required"},
		{
			"upper-case intent digest",
			func(r *PublishRequest) { r.Artifact.IntentDigest = "sha256:" + strings.Repeat("AB", 32) },
			"artifact.intent_digest must be a labeled sha256 digest",
		},
		{
			"short build log digest",
			func(r *PublishRequest) {
				r.Publication.BuildLogDigest = "sha256:" + strings.Repeat("ab", 31)
			},
			"publication.build_log_digest must be a labeled sha256 digest",
		},
		{"long derivation digest", func(r *PublishRequest) {
			r.Admission.Derivation.DerivationSpecDigest = "sha256:" + strings.Repeat("ab", 33)
		}, "admission.derivation.derivation_spec_digest must be a labeled sha256 digest"},
		{
			"trailing text on intent digest",
			func(r *PublishRequest) { r.Artifact.IntentDigest = validDigest + "x" },
			"artifact.intent_digest must be a labeled sha256 digest",
		},
		{
			"leading text on intent digest",
			func(r *PublishRequest) { r.Artifact.IntentDigest = "x" + validDigest },
			"artifact.intent_digest must be a labeled sha256 digest",
		},
		{"blank output id", func(r *PublishRequest) { r.Admission.Derivation.OutputID = "   " }, "admission.derivation.output_id is required"},
		{
			"non-docker target platform",
			func(r *PublishRequest) { r.Admission.Workload.TargetPlatform = "wasm" },
			"admission.workload.target_platform must be empty or docker",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			tc.edit(&request)
			capture, publishErr := publishCaptured(t, operatorTestCaller(), request, nil, http.StatusCreated, http.StatusCreated)
			if publishErr == nil ||
				publishErr.Status != http.StatusBadRequest ||
				publishErr.Code != "invalid_request" ||
				!strings.Contains(publishErr.Message, tc.want) {
				t.Fatalf("Publish = %+v, want 400 invalid_request naming %q", publishErr, tc.want)
			}
			if capture.calls != 0 {
				t.Fatalf("a refused request made %d registry calls", capture.calls)
			}
		})
	}
	emptyPlatform := base
	emptyPlatform.Admission.Workload.TargetPlatform = ""
	capture, publishErr := publishCaptured(t, operatorTestCaller(), emptyPlatform, nil, http.StatusCreated, http.StatusCreated)
	if publishErr != nil || !capture.result.Published {
		t.Fatalf("an empty target platform: %+v %+v", capture.result, publishErr)
	}
	for _, caller := range []CallerIdentity{
		{Path: "", SPIFFEID: "spiffe://execution.internal/operator/local"},
		{Path: "operator/local", SPIFFEID: ""},
		{Path: "   ", SPIFFEID: "spiffe://execution.internal/operator/local"},
		{Path: "operator/local", SPIFFEID: "   "},
	} {
		capture, publishErr := publishCaptured(t, caller, base, nil, http.StatusCreated, http.StatusCreated)
		if publishErr == nil || publishErr.Status != http.StatusForbidden || publishErr.Code != "publish_forbidden" {
			t.Fatalf("caller %+v: got %+v, want 403 publish_forbidden", caller, publishErr)
		}
		t.Logf("caller %+v refused: %v", caller, publishErr)
		if capture.calls != 0 {
			t.Fatalf("a forbidden caller's request made %d registry calls", capture.calls)
		}
	}
}

func TestPublishValidatesArtifactTypeLengthAndCharacters(t *testing.T) {
	const wantError = "artifact.artifact_type must be 1 to 128 characters from A-Z, a-z, 0-9, \".\", \"_\", \"+\", \"/\" and \"-\""
	accepted := []struct {
		name         string
		artifactType string
		wantStored   string
	}{
		{"longest artifact type", strings.Repeat("t", 128), strings.Repeat("t", 128)},
		{"each allowed sign once", "AZaz09._+/-", "AZaz09._+/-"},
		{
			"longest artifact type with white space around it",
			" \t" + strings.Repeat("t", 128) + "\n ",
			strings.Repeat("t", 128),
		},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			request := validPublishRequest()
			request.Artifact.ArtifactType = tc.artifactType
			capture, publishErr := publishCaptured(t, operatorTestCaller(), request, nil, http.StatusCreated, http.StatusCreated)
			if publishErr != nil || !capture.result.Published || len(capture.uploaded) != 5 || capture.registerCalls != 1 {
				t.Fatalf("publish = %+v, published %t, uploads %d, registrations %d", publishErr, capture.result.Published, len(capture.uploaded), capture.registerCalls)
			}
			var manifest Manifest
			if err := json.Unmarshal(capture.uploaded[capture.result.ManifestDigest], &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.ArtifactType != tc.wantStored {
				t.Fatalf("manifest artifact_type = %q, want %q", manifest.ArtifactType, tc.wantStored)
			}
		})
	}

	refused := []struct {
		name         string
		artifactType string
	}{
		{"one character over the longest", strings.Repeat("t", 129)},
		{"padded one character over the longest", "  " + strings.Repeat("t", 129) + "\n"},
		{"control character", "static\x00script"},
		{"line break in the middle", "static\nscript"},
		{"space in the middle", "static script"},
		{"character that is not ASCII", "static-é"},
		{"double quote", `static"script`},
		{"single quote", "static'script"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			request := validPublishRequest()
			request.Artifact.ArtifactType = tc.artifactType
			capture, publishErr := publishCaptured(t, operatorTestCaller(), request, nil, http.StatusCreated, http.StatusCreated)
			t.Logf("%s: %v", tc.name, publishErr)
			if publishErr == nil || publishErr.Status != http.StatusBadRequest || publishErr.Code != "invalid_request" || publishErr.Message != wantError {
				t.Fatalf("publish = %+v, want 400 invalid_request %q", publishErr, wantError)
			}
			if capture.calls != 0 || len(capture.uploaded) != 0 || capture.registerCalls != 0 {
				t.Fatalf(
					"a refused artifact type made %d registry calls, uploaded %d blobs and registered %d times",
					capture.calls, len(capture.uploaded), capture.registerCalls,
				)
			}
		})
	}
}

// Every request field reaches the records, and blobs upload under their digests.
func TestPublishAssemblesSignsAndUploadsTheRequest(t *testing.T) {
	request := validPublishRequest()
	request.Publication.PolicyDecisions = []PolicyDecision{
		{Rule: "z", Result: "a"},
		{Rule: "allow", Result: "c"},
		{Rule: "allow", Result: "b"},
	}
	original := append([]PolicyDecision(nil), request.Publication.PolicyDecisions...)
	capture, publishErr := publishCaptured(t, operatorTestCaller(), request, nil, http.StatusCreated, http.StatusCreated)
	if publishErr != nil || !capture.result.Published {
		t.Fatalf("publish = %+v %+v", capture.result, publishErr)
	}
	if len(capture.uploaded) != 5 || capture.registerCalls != 1 || capture.registerAfterUploads != 5 || capture.registerContentType != "application/json" {
		t.Fatalf(
			"uploads %d, register after %d uploads with content type %q, calls %d",
			len(capture.uploaded),
			capture.registerAfterUploads,
			capture.registerContentType,
			capture.registerCalls,
		)
	}
	for digest, data := range capture.uploaded {
		if digestBytes(data) != digest {
			t.Fatalf("uploaded %d bytes under digest %s whose digest is %s", len(data), digest, digestBytes(data))
		}
	}
	if got := digestBytes(nil); got != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("digestBytes(nil) = %q", got)
	}
	register := arscontract.RegisterArtifactRequest{
		DiscoveryDigest:  capture.result.DiscoveryDigest,
		DescriptorDigest: capture.result.DescriptorDigest,
	}
	if capture.registerRequest != register {
		t.Fatalf("register request = %+v", capture.registerRequest)
	}
	var manifest Manifest
	if err := json.Unmarshal(capture.uploaded[capture.result.ManifestDigest], &manifest); err != nil {
		t.Fatal(err)
	}
	wantManifest := Manifest{
		ArtifactDigest:   capture.result.ArtifactDigest,
		ArtifactType:     "static-service",
		IntentDigest:     testLabeledDigest("aa"),
		RuntimeInterface: request.Admission.Runtime,
	}
	if !reflect.DeepEqual(manifest, wantManifest) {
		t.Fatalf("manifest = %+v, want %+v", manifest, wantManifest)
	}
	var record evidence.ArtifactEvidence
	if err := json.Unmarshal(capture.uploaded[capture.result.EvidenceDigest], &record); err != nil {
		t.Fatal(err)
	}
	publication := record.Claims.Package.Publication
	if publication.Invoker != (evidence.Invoker{Service: "operator/local", Principal: "spiffe://execution.internal/operator/local"}) ||
		publication.BuildLogDigest != testLabeledDigest("ee") ||
		!reflect.DeepEqual(publication.PolicyDecisions, []evidence.PolicyDecision{
			{Rule: "allow", Result: "b"},
			{Rule: "allow", Result: "c"},
			{Rule: "z", Result: "a"},
		}) ||
		!reflect.DeepEqual(request.Publication.PolicyDecisions, original) {
		t.Fatalf("evidence publication = %+v (request decisions %+v)", publication, request.Publication.PolicyDecisions)
	}
	if !record.Claims.Admission.Execution.Access.NetworkAccess || !reflect.DeepEqual(record.Claims.Admission.Execution.Runtime, evidence.ExecutionRuntime{
		EnvironmentVariables: request.Admission.Runtime.EnvironmentVariables,
		RequiredCapabilities: request.Admission.Runtime.RequiredCapabilities,
		MountTargets:         request.Admission.Runtime.MountTargets,
	}) || record.Claims.Admission.Execution.Workload.TargetPlatform != "docker" {
		t.Fatalf("evidence runtime = %+v access = %+v", record.Claims.Admission.Execution.Runtime, record.Claims.Admission.Execution.Access)
	}
	var discovery arscontract.ArtifactDiscovery
	if err := json.Unmarshal(capture.uploaded[capture.result.DiscoveryDigest], &discovery); err != nil {
		t.Fatal(err)
	}
	artifactRef := arscontract.ArtifactIdentity{
		ArtifactDigest: capture.result.ArtifactDigest,
		ArtifactType:   "static-service",
		IntentDigest:   testLabeledDigest("aa"),
	}
	if want := (arscontract.ArtifactDiscovery{
		SchemaVersion: arscontract.ArtifactDiscoverySchemaVersion,
		Artifact:      artifactRef,
		Evidence:      arscontract.ArtifactBlobRef{Digest: capture.result.EvidenceDigest, MediaType: "application/json"},
		Payload:       arscontract.ArtifactBlobRef{Digest: capture.result.PayloadDigest, MediaType: "application/octet-stream"},
	}); discovery != want {
		t.Fatalf("discovery = %+v, want %+v", discovery, want)
	}
	var descriptor arscontract.ArtifactDescriptor
	if err := json.Unmarshal(capture.uploaded[capture.result.DescriptorDigest], &descriptor); err != nil {
		t.Fatal(err)
	}
	if descriptor.SchemaVersion != arscontract.ArtifactDescriptorSchemaVersion ||
		descriptor.Artifact != artifactRef ||
		descriptor.Package.Evidence != discovery.Evidence ||
		descriptor.Package.Payload != discovery.Payload ||
		len(descriptor.Package.Supporting) != 1 ||
		descriptor.Package.Supporting[0] != (arscontract.ArtifactSupportRef{Name: "manifest", Digest: capture.result.ManifestDigest, MediaType: "application/json"}) {
		t.Fatalf("descriptor = %+v", descriptor)
	}
	if _, publishErr := publishCaptured(t, operatorTestCaller(), validPublishRequest(), nil, http.StatusOK, http.StatusOK); publishErr != nil {
		t.Fatalf("a registry answering 200: %+v", publishErr)
	}
}

// White space around the artifact type and output ID reaches neither the
// manifest nor the signed claims.
func TestPublishTrimsKeyFieldsOutOfRecords(t *testing.T) {
	base := validPublishRequest()
	padded := validPublishRequest()
	padded.Artifact.ArtifactType = "  " + padded.Artifact.ArtifactType + "\n"
	padded.Admission.Derivation.OutputID = " " + padded.Admission.Derivation.OutputID + " "
	first, firstErr := publishCaptured(t, operatorTestCaller(), base, nil, http.StatusCreated, http.StatusCreated)
	second, secondErr := publishCaptured(t, operatorTestCaller(), padded, nil, http.StatusCreated, http.StatusCreated)
	if firstErr != nil || secondErr != nil {
		t.Fatalf("publish errors = %+v, %+v", firstErr, secondErr)
	}
	if first.result.ManifestDigest != second.result.ManifestDigest ||
		first.result.ArtifactDigest != second.result.ArtifactDigest {
		t.Fatalf("digests differ: %+v versus %+v", first.result, second.result)
	}
	var firstRecord, secondRecord evidence.ArtifactEvidence
	if err := json.Unmarshal(first.uploaded[first.result.EvidenceDigest], &firstRecord); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(second.uploaded[second.result.EvidenceDigest], &secondRecord); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(firstRecord.Claims, secondRecord.Claims) {
		t.Fatalf("signed claims differ: %+v versus %+v", firstRecord.Claims, secondRecord.Claims)
	}
}

// Without a signature AGS uploads nothing. The caller learns whether another
// try can work, and the reason goes into AGS's log only.
func TestPublishWithoutASignature(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want Error
	}{
		{"the store is away", fmt.Errorf("%w: it is sealed", secretstore.ErrUnavailable), Error{http.StatusServiceUnavailable, "secret_store_unavailable", "AGS got no signature, because the secret store is not available; publish again once it is"}},
		{"the store refuses", fmt.Errorf("%w: role ags", secretstore.ErrRefused), Error{http.StatusInternalServerError, "publish_failed", "AGS cannot sign the artifact evidence; its operator finds the reason in the signing_failure line of AGS's log"}},
		{"another key", errors.New("does not verify"), Error{http.StatusInternalServerError, "publish_failed", "AGS cannot sign the artifact evidence; its operator finds the reason in the signing_failure line of AGS's log"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := captureLog(t)
			capture, publishErr := publishCaptured(t, operatorTestCaller(), validPublishRequest(), failingSigner{tc.err}, http.StatusCreated, http.StatusCreated)
			if publishErr == nil || *publishErr != tc.want {
				t.Errorf("Publish = %+v, want %+v", publishErr, tc.want)
			}
			if capture.calls != 0 {
				t.Errorf("a publish without a signature made %d registry calls", capture.calls)
			}
			want := `{"event":"signing_failure","service":"artifact-governance","dependency":"secret-store","error":"` + tc.err.Error() + `"}`
			if got := logged.String(); strings.Count(got, want) != 1 {
				t.Errorf("AGS logged %q, want one line %s", got, want)
			}
		})
	}
}

// The log line carries the inbound request's trace ID, so the operator can
// match it to AGS's inbound_request_complete event.
func TestSigningFailureEventCarriesTheTrace(t *testing.T) {
	logged := captureLog(t)
	signingFailed(observability.WithTraceContext(t.Context(), observability.TraceContext{TraceID: "0123456789abcdef0123456789abcdef", RequestID: "0123456789abcdef"}), errors.New("no signature"))
	want := `{"event":"signing_failure","trace_id":"0123456789abcdef0123456789abcdef","request_id":"0123456789abcdef","service":"artifact-governance","dependency":"secret-store","error":"no signature"}` + "\n"
	if got := logged.String(); !strings.HasSuffix(got, " "+want) || strings.Count(got, "\n") != 1 {
		t.Errorf("AGS logged %q, want one line that ends with %s", got, want)
	}
}

// checkReady answers false for an unreachable registry, a status other than
// 200 (even with a healthy body) and an answer cut off before its end.
func TestReadinessCheckRefusesUnreachableNon200AndCutAnswer(t *testing.T) {
	healthy := `{"status":"healthy","ready":true}`
	for _, tc := range []struct {
		name      string
		transport http.RoundTripper
	}{
		{"unreachable registry", failingTransport{}},
		{
			"another status than 200",
			&answeringTransport{
				statuses: map[string]int{"GET /health": http.StatusServiceUnavailable},
				answered: "GET /health",
				body:     newEndlessAnswer(healthy, len(healthy)),
			},
		},
		{"answer cut off", &cutTransport{body: &cutAnswer{content: strings.NewReader(healthy), err: io.ErrUnexpectedEOF}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := Service{
				arsClient: &dependencyClient{baseURL: mustParseURL(t, "https://registry.invalid"), client: &http.Client{Timeout: time.Minute, Transport: tc.transport}},
				signer:    failingSigner{},
			}
			if service.Health(context.Background()).ArtifactRegistryHealthy {
				t.Fatal("readiness check reports the registry ready")
			}
		})
	}
}

// Each Health field reports both values: the registry ready or not, and the
// signer ready or not.
func TestHealthReportsEachFieldWhenReadyOrNot(t *testing.T) {
	healthy := `{"status":"healthy","ready":true}`
	transport := func(status int) http.RoundTripper {
		return &answeringTransport{statuses: map[string]int{"GET /health": status}, answered: "GET /health", body: newEndlessAnswer(healthy, len(healthy))}
	}
	for _, tc := range []struct {
		name      string
		transport http.RoundTripper
		signer    sign.Signer
		want      HealthSnapshot
	}{
		{"registry and signer ready", transport(http.StatusOK), failingSigner{}, HealthSnapshot{ArtifactRegistryHealthy: true, SignerReady: true}},
		{
			"registry not ready, signer ready",
			transport(http.StatusServiceUnavailable),
			failingSigner{},
			HealthSnapshot{ArtifactRegistryHealthy: false, SignerReady: true},
		},
		{"registry ready, signer not ready", transport(http.StatusOK), failingSigner{errors.New("sealed")}, HealthSnapshot{ArtifactRegistryHealthy: true, SignerReady: false}},
		{"neither ready", transport(http.StatusServiceUnavailable), failingSigner{errors.New("sealed")}, HealthSnapshot{ArtifactRegistryHealthy: false, SignerReady: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := Service{
				arsClient: &dependencyClient{baseURL: mustParseURL(t, "https://registry.invalid"), client: &http.Client{Timeout: time.Minute, Transport: tc.transport}},
				signer:    tc.signer,
			}
			if got := service.Health(context.Background()); got != tc.want {
				t.Fatalf("Health = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A registration whose connection breaks before an answer or part-way
// through it is an unavailable registry, naming the registration step, and
// publishes nothing.
func TestRegistrationConnectionBreakIsUnavailableNotPublished(t *testing.T) {
	for _, tc := range []struct {
		name    string
		partial string
	}{
		{"before the answer", ""},
		{
			"in the middle of the answer",
			"HTTP/1.1 201 Created\r\nX-Registry-Secret: /var/lib/ars/key\r\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buffer := captureLog(t)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/artifacts:register" {
					w.WriteHeader(http.StatusCreated)
					return
				}
				conn, buffered, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Errorf("hijack: %v", err)
					return
				}
				if tc.partial != "" {
					if _, err := buffered.WriteString(tc.partial); err != nil {
						t.Errorf("write partial answer: %v", err)
					}
					if err := buffered.Flush(); err != nil {
						t.Errorf("flush partial answer: %v", err)
					}
				}
				_ = conn.Close()
			})
			result, publishErr := publishWithHandler(t, handler)
			if result.Published || publishErr == nil || publishErr.Status != http.StatusServiceUnavailable || publishErr.Code != "artifact_registry_unavailable" ||
				!strings.HasPrefix(publishErr.Message, "the artifact registry did not answer the registration of discovery record sha256:") ||
				!strings.HasSuffix(publishErr.Message, "; publish again once the artifact registry is reachable") {
				t.Fatalf("result %+v error %+v", result, publishErr)
			}
			for _, leak := range []string{"X-Registry-Secret", "/var/lib/ars", "/key"} {
				if strings.Contains(publishErr.Message, leak) {
					t.Fatalf("caller message %q carries %q from the broken answer", publishErr.Message, leak)
				}
			}
			events := registryFailureEvents(t, buffer)
			if len(events) != 1 {
				t.Fatalf("logged %d artifact_registry_failure events, want 1: %q", len(events), buffer.String())
			}
			operation, _ := events[0]["operation"].(string)
			if !strings.HasPrefix(operation, "the registration of discovery record sha256:") || events[0]["error"] == nil {
				t.Fatalf("logged %v, want one event naming the registration step and the transport error", events)
			}
		})
	}
}

// The default registry-unavailable error tells the caller nothing about the
// address, path or key in the cause, and logs the cause.
func TestUnavailableRegistryDefaultErrorHidesDetailsAndLogsCause(t *testing.T) {
	buffer := captureLog(t)
	cause := errors.New("dial tcp 192.0.2.10:8443 failed: open /etc/ags/tls/client-key.pem: permission denied")
	publishErr := registryUnavailable(context.Background(), cause)
	const want = "AGS could not send its request to the artifact registry; publish again once the artifact registry is reachable"
	if publishErr == nil ||
		publishErr.Status != http.StatusServiceUnavailable ||
		publishErr.Code != "artifact_registry_unavailable" ||
		publishErr.Message != want {
		t.Fatalf("registryUnavailable = %+v, want 503 artifact_registry_unavailable with the default text", publishErr)
	}
	for _, leak := range []string{"192.0.2.10", "8443", "/etc/ags", "client-key.pem"} {
		if strings.Contains(publishErr.Message, leak) {
			t.Fatalf("caller message %q carries %q", publishErr.Message, leak)
		}
	}
	events := registryFailureEvents(t, buffer)
	if len(events) != 1 || events[0]["operation"] != nil || events[0]["status"] != nil {
		t.Fatalf("logged %v, want one event with no operation or status", events)
	}
	logged, _ := events[0]["error"].(string)
	if !strings.Contains(logged, "192.0.2.10:8443") || !strings.Contains(logged, "/etc/ags/tls/client-key.pem") {
		t.Fatalf("logged error %q does not name the cause %q", logged, cause)
	}
}

// Lists that are missing and lists sent empty keep their shape in the stored
// manifest and evidence (null versus [], mount_targets omitted, policy
// decisions []), while the signed claims normalize both to [].
func TestMissingAndEmptyListsInStoredAndSignedEvidence(t *testing.T) {
	omitted := validPublishRequest()
	omitted.Admission.Runtime = RuntimeInterface{}
	omitted.Publication.PolicyDecisions = nil
	explicit := validPublishRequest()
	explicit.Admission.Runtime = RuntimeInterface{EnvironmentVariables: []string{}, RequiredCapabilities: []string{}, MountTargets: []string{}}
	explicit.Publication.PolicyDecisions = []PolicyDecision{}
	var signed [2]string
	for i, tc := range []struct {
		request PublishRequest
		lists   string
	}{
		{omitted, `"environment_variables":null,"required_capabilities":null`},
		{explicit, `"environment_variables":[],"required_capabilities":[]`},
	} {
		capture, publishErr := publishCaptured(t, operatorTestCaller(), tc.request, nil, http.StatusCreated, http.StatusCreated)
		if publishErr != nil {
			t.Fatalf("publish = %+v", publishErr)
		}
		raw := capture.uploaded[capture.result.EvidenceDigest]
		if !strings.Contains(string(raw), tc.lists) || !strings.Contains(string(raw), `"policy_decisions":[]`) || strings.Contains(string(raw), "mount_targets") {
			t.Fatalf("stored evidence = %s, want %s, policy_decisions [] and no mount_targets", raw, tc.lists)
		}
		manifest := capture.uploaded[capture.result.ManifestDigest]
		if !strings.Contains(string(manifest), tc.lists) || strings.Contains(string(manifest), "mount_targets") {
			t.Fatalf("manifest = %s, want %s and no mount_targets", manifest, tc.lists)
		}
		var record evidence.ArtifactEvidence
		if err := json.Unmarshal(raw, &record); err != nil {
			t.Fatal(err)
		}
		canonical, err := record.CanonicalBytes()
		if err != nil {
			t.Fatal(err)
		}
		signed[i] = string(canonical)
		emptyLists := `"environment_variables":[],"required_capabilities":[]`
		if !strings.Contains(signed[i], emptyLists) ||
			!strings.Contains(signed[i], `"policy_decisions":[]`) ||
			strings.Contains(signed[i], "mount_targets") {
			t.Fatalf("signed claims = %s, want [] for empty lists and no mount_targets", signed[i])
		}
	}
	if signed[0] != signed[1] {
		t.Fatalf("signed claims differ:\nmissing %s\nempty   %s", signed[0], signed[1])
	}
}

func writeTestClientCertificate(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	certificate := server.TLS.Certificates[0]
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client-key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func testServiceConfig(t *testing.T, certFile, keyFile string) config.Config {
	t.Helper()
	store := secretstoretest.NewServer(t, "ags")
	return config.Config{
		HTTP: config.HTTPConfig{
			BindAddress:            "127.0.0.1",
			Port:                   0,
			ReadTimeoutSeconds:     5,
			WriteTimeoutSeconds:    5,
			ShutdownTimeoutSeconds: 5,
		},
		TLS: config.TLSConfig{
			CertFile:     "/etc/ags/tls/server.pem",
			KeyFile:      "/etc/ags/tls/server-key.pem",
			ClientCAFile: "/etc/ags/tls/client-ca.pem",
		},
		Security:      config.SecurityConfig{BootstrapIssuerCommonName: "bootstrap-ca"},
		Authorization: config.AuthorizationConfig{AllowedSPIFFEPathPrefixes: []string{"operator/local"}},
		Dependencies: config.DependenciesConfig{ArtifactRegistry: config.DependencyConfig{
			BaseURL:        "https://ars.test:8443",
			ServerName:     "server.ars.test",
			ClientCertFile: certFile,
			ClientKeyFile:  keyFile,
			RootCAFile:     certFile,
			TimeoutSeconds: 7,
		}},
		Signer: config.SignerConfig{
			Algorithm:    "ed25519",
			KeyID:        " ags-test-signer ",
			KeyName:      "ags-signing-1",
			PublicKeyHex: hex.EncodeToString(store.Memory.AddSigningKey("ags-signing-1")),
		},
		SecretStore: store.Config(),
	}
}

// NewService configures the registry client and refuses bad setup.
func TestNewServiceBuildsItsRegistryClientAndRefusesBadSetup(t *testing.T) {
	certFile, keyFile := writeTestClientCertificate(t)
	service, err := NewService(testServiceConfig(t, certFile, keyFile))
	if err != nil {
		t.Fatalf("NewService = %v", err)
	}
	transport := service.arsClient.client.Transport.(interface{ Unwrap() http.RoundTripper }).Unwrap().(*http.Transport)
	tlsConfig := transport.TLSClientConfig
	if service.arsClient.client.Timeout != 7*time.Second ||
		tlsConfig.MinVersion != tls.VersionTLS12 ||
		tlsConfig.ServerName != "server.ars.test" ||
		len(tlsConfig.Certificates) != 1 {
		t.Fatalf("timeout %v, TLS %+v", service.arsClient.client.Timeout, tlsConfig)
	}
	if err := service.CheckSigner(t.Context()); err != nil || service.signer.KeyID() != "ags-test-signer" {
		t.Fatalf("CheckSigner = %v, key ID %q", err, service.signer.KeyID())
	}
	rootPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	expectedRoots := x509.NewCertPool()
	if !expectedRoots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("the test client certificate is not a certificate")
	}
	if tlsConfig.InsecureSkipVerify {
		t.Fatal("the registry client disables TLS certificate verification")
	}
	if tlsConfig.RootCAs == nil || !tlsConfig.RootCAs.Equal(expectedRoots) {
		t.Fatal("the registry client RootCAs is not the pool made from the configured file")
	}
	for _, tc := range []struct {
		name string
		want string
		edit func(*config.Config)
	}{
		{"invalid config", "http.bind_address is required", func(c *config.Config) { c.HTTP.BindAddress = " " }},
		{"missing client certificate", "load client certificate", func(c *config.Config) {
			c.Dependencies.ArtifactRegistry.ClientCertFile = filepath.Join(t.TempDir(), "missing.pem")
		}},
		{"missing root CA", "read root ca", func(c *config.Config) {
			c.Dependencies.ArtifactRegistry.RootCAFile = filepath.Join(t.TempDir(), "missing.pem")
		}},
		{"empty root CA", "append root ca", func(c *config.Config) {
			path := filepath.Join(t.TempDir(), "empty.pem")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			c.Dependencies.ArtifactRegistry.RootCAFile = path
		}},
		{"root CA holds no certificate", "append root ca", func(c *config.Config) {
			path := filepath.Join(t.TempDir(), "no-cert.pem")
			if err := os.WriteFile(path, []byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			c.Dependencies.ArtifactRegistry.RootCAFile = path
		}},
		{"missing login key", "open secret_store.client_key_file", func(c *config.Config) {
			c.SecretStore.ClientKeyFile = filepath.Join(t.TempDir(), "missing.pem")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServiceConfig(t, certFile, keyFile)
			tc.edit(&cfg)
			broken, err := NewService(cfg)
			if broken != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewService = %v, %v; want no service and an error containing %q", broken, err, tc.want)
			}
			t.Logf("%s: %v", tc.name, err)
		})
	}
}

// An answer from the registry is read up to 65,536 bytes, and one byte more
// tells whether it is longer, for refusals and for the health answer.
func TestRegistryAnswerLimitIs65536Bytes(t *testing.T) {
	for _, tc := range []struct {
		name          string
		size          int
		wantTruncated bool
	}{
		{"answer of 65536 bytes", 65536, false},
		{"answer of 65537 bytes", 65537, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buffer := captureLog(t)
			answer := newEndlessAnswer(`{"error":"x"}`, tc.size)
			transport := &answeringTransport{
				statuses: map[string]int{"PUT /v1/blobs/": http.StatusInternalServerError, "POST /v1/artifacts:register": http.StatusCreated},
				answered: "PUT /v1/blobs/",
				body:     answer,
			}
			publishErr, _ := publishToRegistryURL(t, "https://registry.invalid", &http.Client{Transport: transport})
			if publishErr == nil || publishErr.Status != http.StatusServiceUnavailable {
				t.Fatalf("publish with a %d-byte answer = %+v, want 503", tc.size, publishErr)
			}
			if answer.read > 65537 {
				t.Fatalf("AGS read %d bytes of the answer, want at most 65537", answer.read)
			}
			events := registryFailureEvents(t, buffer)
			if len(events) != 1 {
				t.Fatalf("logged %d artifact_registry_failure events, want 1", len(events))
			}
			truncated, _ := events[0]["answer_truncated"].(bool)
			gotError, _ := events[0]["registry_error"].(string)
			wantError := "x"
			if tc.wantTruncated {
				wantError = ""
			}
			if truncated != tc.wantTruncated || events[0]["answer_bytes"] != float64(65536) || gotError != wantError {
				t.Fatalf("logged %v, want %d bytes read and truncated=%v", events[0], 65536, tc.wantTruncated)
			}
		})
	}

	healthy := `{"status":"healthy","ready":true}`
	for _, tc := range []struct {
		name        string
		size        int
		wantHealthy bool
	}{
		{"health answer of 65536 bytes", 65536, true},
		{"health answer of 65537 bytes", 65537, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			padded := newEndlessAnswer("", tc.size)
			copy(padded.content[tc.size-len(healthy):], healthy)
			client := &dependencyClient{
				baseURL: mustParseURL(t, "https://registry.invalid"),
				client: &http.Client{
					Timeout: time.Minute,
					Transport: &answeringTransport{
						statuses: map[string]int{"GET /health": http.StatusOK},
						answered: "GET /health",
						body:     padded,
					},
				},
			}
			if got := client.checkReady(context.Background()); got != tc.wantHealthy {
				t.Fatalf("health answer of %d bytes: healthy = %v, want %v", tc.size, got, tc.wantHealthy)
			}
			if padded.read > 65537 {
				t.Fatalf("AGS read %d bytes of the health answer, want at most 65537", padded.read)
			}
		})
	}
}

// A publish request may have 45,005,484 bytes.
func TestPublishRequestLimitIs45005484Bytes(t *testing.T) {
	if int64(MaxRequestBytes) != 45005484 {
		t.Fatalf("MaxRequestBytes = %d, want 45005484", MaxRequestBytes)
	}
	tooLarge := RequestTooLarge()
	if tooLarge.Status != http.StatusRequestEntityTooLarge ||
		tooLarge.Code != codeRequestTooLarge ||
		!strings.Contains(tooLarge.Message, "the publish request is longer than the 45005484 bytes") {
		t.Fatalf("RequestTooLarge = %+v, want 413 %s naming 45005484 bytes", tooLarge, codeRequestTooLarge)
	}
}

// Each text field of the registry failure log line is cut after 512 bytes.
func TestLogFieldCutIs512Bytes(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"field of 512 bytes", 512},
		{"field of 513 bytes", 513},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buffer := captureLog(t)
			value := strings.Repeat("e", tc.size)
			registryUnavailable(context.Background(), &registryRequestError{operation: "x", err: errors.New(value)})
			events := registryFailureEvents(t, buffer)
			if len(events) != 1 {
				t.Fatalf("logged %d artifact_registry_failure events, want 1", len(events))
			}
			logged, _ := events[0]["error"].(string)
			if logged != value[:512] {
				t.Fatalf("logged error of %d bytes, want the first 512 bytes", len(logged))
			}
		})
	}
}

// Each of the three request digest fields accepts a labeled SHA-256 digest
// that contains the digit 0.
func TestPublishAcceptsDigestsContainingZeroInEachDigestField(t *testing.T) {
	digest := "sha256:0" + strings.Repeat("1", 63)
	for _, tc := range []struct {
		name string
		edit func(*PublishRequest)
	}{
		{"artifact.intent_digest", func(request *PublishRequest) { request.Artifact.IntentDigest = digest }},
		{"publication.build_log_digest", func(request *PublishRequest) { request.Publication.BuildLogDigest = digest }},
		{
			"admission.derivation.derivation_spec_digest",
			func(request *PublishRequest) { request.Admission.Derivation.DerivationSpecDigest = digest },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := validPublishRequest()
			tc.edit(&request)
			capture, publishErr := publishCaptured(t, operatorTestCaller(), request, nil, http.StatusCreated, http.StatusCreated)
			if publishErr != nil || !capture.result.Published {
				t.Fatalf("Publish = %+v, %v, want published", capture.result, publishErr)
			}
		})
	}
}

// A nil publish request is refused as an invalid request with 400 and the
// message that the body is required, and no registry is contacted.
func TestValidatePublishRequestRefusesANilRequest(t *testing.T) {
	calls := 0
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("stand-in registry answer"))
	}))
	t.Cleanup(registry.Close)
	validation, publishErr := validatePublishRequest(operatorTestCaller(), nil)
	if publishErr == nil ||
		publishErr.Status != http.StatusBadRequest ||
		publishErr.Code != codeInvalidRequest ||
		publishErr.Message != "request body is required" {
		t.Fatalf("validatePublishRequest(caller, nil) = %+v, want 400 %s request body is required", publishErr, codeInvalidRequest)
	}
	if !reflect.DeepEqual(validation, publishValidation{}) {
		t.Fatalf("validatePublishRequest(caller, nil) = %+v, want an empty validation", validation)
	}
	if calls != 0 {
		t.Fatalf("a nil request made %d registry calls", calls)
	}
	if strings.Contains(publishErr.Message, "stand-in registry answer") {
		t.Fatalf("refusal message %q carries the stand-in's answer", publishErr.Message)
	}
	t.Logf("validatePublishRequest refused a nil request: %v", publishErr)
}

// Policy decisions with the same rule are ordered by result, others by rule,
// and the caller's own list keeps its order.
func TestNormalizePolicyDecisionsOrdersAndKeepsTheCallersList(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []PolicyDecision
		want  []PolicyDecision
	}{
		{
			name: "same rule ordered by result",
			input: []PolicyDecision{
				{Rule: "allow", Result: "z"},
				{Rule: "allow", Result: "a"},
				{Rule: "allow", Result: "m"},
			},
			want: []PolicyDecision{
				{Rule: "allow", Result: "a"},
				{Rule: "allow", Result: "m"},
				{Rule: "allow", Result: "z"},
			},
		},
		{
			name: "different rules ordered by rule",
			input: []PolicyDecision{
				{Rule: "z", Result: "a"},
				{Rule: "a", Result: "z"},
				{Rule: "m", Result: "b"},
			},
			want: []PolicyDecision{
				{Rule: "a", Result: "z"},
				{Rule: "m", Result: "b"},
				{Rule: "z", Result: "a"},
			},
		},
		{
			name: "more than twelve entries with mixed rules and results",
			input: []PolicyDecision{
				{Rule: "release", Result: "gated"},
				{Rule: "build", Result: "allowed"},
				{Rule: "release", Result: "allowed"},
				{Rule: "audit", Result: "recorded"},
				{Rule: "build", Result: "denied"},
				{Rule: "release", Result: "denied"},
				{Rule: "build", Result: "allowed"},
				{Rule: "inspect", Result: "allowed"},
				{Rule: "audit", Result: "skipped"},
				{Rule: "release", Result: "allowed"},
				{Rule: "build", Result: "gated"},
				{Rule: "inspect", Result: "denied"},
				{Rule: "release", Result: "recorded"},
			},
			want: []PolicyDecision{
				{Rule: "audit", Result: "recorded"},
				{Rule: "audit", Result: "skipped"},
				{Rule: "build", Result: "allowed"},
				{Rule: "build", Result: "allowed"},
				{Rule: "build", Result: "denied"},
				{Rule: "build", Result: "gated"},
				{Rule: "inspect", Result: "allowed"},
				{Rule: "inspect", Result: "denied"},
				{Rule: "release", Result: "allowed"},
				{Rule: "release", Result: "allowed"},
				{Rule: "release", Result: "denied"},
				{Rule: "release", Result: "gated"},
				{Rule: "release", Result: "recorded"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := append([]PolicyDecision(nil), tc.input...)
			got := normalizePolicyDecisions(tc.input)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("normalizePolicyDecisions = %+v, want %+v", got, tc.want)
			}
			if !reflect.DeepEqual(tc.input, original) {
				t.Fatalf("normalizePolicyDecisions changed the caller's list: %+v, want %+v", tc.input, original)
			}
		})
	}
}

// A malformed dependency address is refused when the client is built with
// the error of url.Parse.
func TestNewDependencyClientReportsMalformedURL(t *testing.T) {
	certFile, keyFile := writeTestClientCertificate(t)
	for _, tc := range []struct {
		name    string
		baseURL string
	}{
		{"invalid URL escape", "https://%zz"},
		{"missing scheme", "://missing-scheme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := newDependencyClient(config.DependencyConfig{
				BaseURL:        tc.baseURL,
				ServerName:     "server.ars.test",
				ClientCertFile: certFile,
				ClientKeyFile:  keyFile,
				RootCAFile:     certFile,
				TimeoutSeconds: 5,
			})
			if client != nil || err == nil || !strings.HasPrefix(err.Error(), "parse dependency url:") {
				t.Fatalf("newDependencyClient = %v, %v, want no client and a parse dependency url error", client, err)
			}
			t.Logf("newDependencyClient refused %q: %v", tc.baseURL, err)
		})
	}
}

// A nil context makes building an HTTP request fail, so dependencyClient
// returns that error and sends nothing to the registry.
func TestDependencyClientRequestBuildErrorsWithANilContext(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(*dependencyClient) error
		want string
	}{
		{
			name: "blob upload",
			call: func(client *dependencyClient) error {
				return client.putBlob(nil, testLabeledDigest("aa"), []byte("payload"))
			},
			want: "build blob upload request: net/http: nil Context",
		},
		{
			name: "registration",
			call: func(client *dependencyClient) error {
				return client.registerArtifact(nil, arscontract.RegisterArtifactRequest{
					DiscoveryDigest:  testLabeledDigest("aa"),
					DescriptorDigest: testLabeledDigest("bb"),
				})
			},
			want: "build register request: net/http: nil Context",
		},
		{
			name: "health request",
			call: func(client *dependencyClient) error {
				response, err := client.get(nil, "/health")
				if response != nil {
					return errors.New("get returned a response with a nil context")
				}
				return err
			},
			want: "net/http: nil Context",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("stand-in registry answer"))
			}))
			t.Cleanup(registry.Close)
			baseURL, err := url.Parse(registry.URL)
			if err != nil {
				t.Fatal(err)
			}
			client := &dependencyClient{baseURL: baseURL, client: registry.Client()}
			got := tc.call(client)
			if got == nil || got.Error() != tc.want {
				t.Fatalf("%s with a nil context = %v, want %q", tc.name, got, tc.want)
			}
			if calls != 0 {
				t.Fatalf("%s with a nil context made %d registry calls", tc.name, calls)
			}
			if strings.Contains(got.Error(), "stand-in registry answer") {
				t.Fatalf("error %q carries the stand-in's answer", got)
			}
			t.Logf("%s with a nil context: %v", tc.name, got)
		})
	}
}

// buildArtifactEvidence propagates the error of CanonicalBytes when the
// record's claims are invalid.
func TestBuildArtifactEvidenceReturnsTheCanonicalBytesError(t *testing.T) {
	identity, err := evidence.NewArtifactIdentity(
		digestBytes([]byte("payload bytes")),
		"static-service",
		testLabeledDigest("aa"),
		"spiffe://execution.internal/operator/local",
	)
	if err != nil {
		t.Fatal(err)
	}
	request := validPublishRequest()
	manifest := Manifest{
		ArtifactDigest:   identity.ArtifactDigest,
		ArtifactType:     "static-service",
		IntentDigest:     request.Artifact.IntentDigest,
		RuntimeInterface: request.Admission.Runtime,
	}
	metadata := DerivationMetadata{
		DerivationSpecDigest: request.Admission.Derivation.DerivationSpecDigest,
		OutputID:             request.Admission.Derivation.OutputID,
	}
	invoker := InvokerInfo{
		Service:   "operator/local",
		Principal: "spiffe://execution.internal/operator/local",
	}
	for _, tc := range []struct {
		name string
		edit func(*DerivationMetadata, *PublishRequest)
		want string
	}{
		{
			name: "invalid derivation digest",
			edit: func(metadata *DerivationMetadata, request *PublishRequest) {
				metadata.DerivationSpecDigest = "sha256:not-hex"
			},
			want: "claims.admission.authorization.derivation.derivation_spec_digest: must be a labeled sha256 digest",
		},
		{
			name: "blank output id",
			edit: func(metadata *DerivationMetadata, request *PublishRequest) {
				metadata.OutputID = " "
			},
			want: "claims.admission.authorization.derivation.output_id is required",
		},
		{
			name: "invalid target platform",
			edit: func(metadata *DerivationMetadata, request *PublishRequest) {
				request.Admission.Workload.TargetPlatform = "wasm"
			},
			want: "claims.admission.execution.workload.target_platform must be empty or docker",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			editedMetadata := metadata
			editedRequest := request
			tc.edit(&editedMetadata, &editedRequest)
			service := Service{}
			record, err := service.buildArtifactEvidence(context.Background(), identity, manifest, editedMetadata, editedRequest, invoker)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("buildArtifactEvidence() = %v, want %q", err, tc.want)
			}
			if !reflect.DeepEqual(record, evidence.ArtifactEvidence{}) {
				t.Fatalf("buildArtifactEvidence() = %+v, want a zero record", record)
			}
			t.Logf("buildArtifactEvidence refused the claims: %v", err)
		})
	}
}
