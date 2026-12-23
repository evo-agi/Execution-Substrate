package publish

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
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
)

type failingSigner struct{ err error }

func (f failingSigner) SignDetached([]byte) (string, error) { return "", f.err }
func (failingSigner) Algorithm() string                     { return "ed25519" }
func (failingSigner) KeyID() string                         { return "ags-test-signer" }

type capturedPublish struct {
	result               PublishResult
	uploaded             map[string][]byte
	registerRequest      arscontract.RegisterArtifactRequest
	registerAfterUploads int
	registerContentType  string
	registerCalls        int
}

// publishCaptured publishes request to a stand-in registry and returns what it sent.
func publishCaptured(t *testing.T, caller CallerIdentity, request PublishRequest, signer sign.Signer, uploadStatus, registerStatus int) (capturedPublish, *Error) {
	t.Helper()
	var mu sync.Mutex
	capture := capturedPublish{uploaded: map[string][]byte{}}
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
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
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if signer, err = sign.NewEd25519Signer("ags-test-signer", hex.EncodeToString(privateKey), hex.EncodeToString(publicKey)); err != nil {
			t.Fatal(err)
		}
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
	if !isLabeledSHA256Digest(" \n" + validDigest + "\t") {
		t.Fatal("white space around a labeled digest is refused")
	}
	for _, tc := range []struct {
		name string
		edit func(*PublishRequest)
		want string
	}{
		{"invalid payload base64", func(r *PublishRequest) { r.ArtifactPayloadB64 = "not base64!" }, "artifact_payload_b64 must be valid base64"},
		{"blank artifact type", func(r *PublishRequest) { r.Artifact.ArtifactType = "   " }, "artifact.artifact_type is required"},
		{"upper-case intent digest", func(r *PublishRequest) { r.Artifact.IntentDigest = "sha256:" + strings.Repeat("AB", 32) }, "artifact.intent_digest must be a labeled sha256 digest"},
		{"short build log digest", func(r *PublishRequest) { r.Publication.BuildLogDigest = "sha256:" + strings.Repeat("ab", 31) }, "publication.build_log_digest must be a labeled sha256 digest"},
		{"long derivation digest", func(r *PublishRequest) {
			r.Admission.Derivation.DerivationSpecDigest = "sha256:" + strings.Repeat("ab", 33)
		}, "admission.derivation.derivation_spec_digest must be a labeled sha256 digest"},
		{"trailing text on intent digest", func(r *PublishRequest) { r.Artifact.IntentDigest = validDigest + "x" }, "artifact.intent_digest must be a labeled sha256 digest"},
		{"leading text on intent digest", func(r *PublishRequest) { r.Artifact.IntentDigest = "x" + validDigest }, "artifact.intent_digest must be a labeled sha256 digest"},
		{"blank output id", func(r *PublishRequest) { r.Admission.Derivation.OutputID = "   " }, "admission.derivation.output_id is required"},
		{"non-docker target platform", func(r *PublishRequest) { r.Admission.Workload.TargetPlatform = "wasm" }, "admission.workload.target_platform must be empty or docker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			tc.edit(&request)
			capture, publishErr := publishCaptured(t, operatorTestCaller(), request, nil, http.StatusCreated, http.StatusCreated)
			if publishErr == nil || publishErr.Status != http.StatusBadRequest || publishErr.Code != "invalid_request" || !strings.Contains(publishErr.Message, tc.want) {
				t.Fatalf("Publish = %+v, want 400 invalid_request naming %q", publishErr, tc.want)
			}
			if len(capture.uploaded) != 0 || capture.registerCalls != 0 {
				t.Fatalf("a refused request uploaded %d blobs and registered %d times", len(capture.uploaded), capture.registerCalls)
			}
		})
	}
	emptyPlatform := base
	emptyPlatform.Admission.Workload.TargetPlatform = ""
	if capture, publishErr := publishCaptured(t, operatorTestCaller(), emptyPlatform, nil, http.StatusCreated, http.StatusCreated); publishErr != nil || !capture.result.Published {
		t.Fatalf("an empty target platform: %+v %+v", capture.result, publishErr)
	}
	for _, caller := range []CallerIdentity{
		{Path: "", SPIFFEID: "spiffe://execution.internal/operator/local"},
		{Path: "operator/local", SPIFFEID: ""},
		{Path: "   ", SPIFFEID: "spiffe://execution.internal/operator/local"},
	} {
		capture, publishErr := publishCaptured(t, caller, base, nil, http.StatusCreated, http.StatusCreated)
		if publishErr == nil || publishErr.Status != http.StatusForbidden || publishErr.Code != "publish_forbidden" {
			t.Fatalf("caller %+v: got %+v, want 403 publish_forbidden", caller, publishErr)
		}
		if len(capture.uploaded) != 0 || capture.registerCalls != 0 {
			t.Fatalf("a forbidden caller's request uploaded %d blobs and registered %d times", len(capture.uploaded), capture.registerCalls)
		}
	}
}

// Every request field reaches the records, and blobs upload under their digests.
func TestPublishAssemblesSignsAndUploadsTheRequest(t *testing.T) {
	request := validPublishRequest()
	request.Publication.PolicyDecisions = []PolicyDecision{{Rule: "z", Result: "x"}, {Rule: "allow", Result: "c"}, {Rule: "allow", Result: "b"}}
	original := append([]PolicyDecision(nil), request.Publication.PolicyDecisions...)
	capture, publishErr := publishCaptured(t, operatorTestCaller(), request, nil, http.StatusCreated, http.StatusCreated)
	if publishErr != nil || !capture.result.Published {
		t.Fatalf("publish = %+v %+v", capture.result, publishErr)
	}
	if len(capture.uploaded) != 5 || capture.registerCalls != 1 || capture.registerAfterUploads != 5 || capture.registerContentType != "application/json" {
		t.Fatalf("uploads %d, register after %d uploads with content type %q, calls %d", len(capture.uploaded), capture.registerAfterUploads, capture.registerContentType, capture.registerCalls)
	}
	for digest, data := range capture.uploaded {
		if digestBytes(data) != digest {
			t.Fatalf("uploaded %d bytes under digest %s whose digest is %s", len(data), digest, digestBytes(data))
		}
	}
	if got := digestBytes(nil); got != "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("digestBytes(nil) = %q", got)
	}
	if capture.registerRequest != (arscontract.RegisterArtifactRequest{DiscoveryDigest: capture.result.DiscoveryDigest, DescriptorDigest: capture.result.DescriptorDigest}) {
		t.Fatalf("register request = %+v", capture.registerRequest)
	}
	var manifest Manifest
	if err := json.Unmarshal(capture.uploaded[capture.result.ManifestDigest], &manifest); err != nil {
		t.Fatal(err)
	}
	if want := (Manifest{ArtifactDigest: capture.result.ArtifactDigest, ArtifactType: "static-service", IntentDigest: testLabeledDigest("aa"), RuntimeInterface: request.Admission.Runtime}); !reflect.DeepEqual(manifest, want) {
		t.Fatalf("manifest = %+v, want %+v", manifest, want)
	}
	var record evidence.ArtifactEvidence
	if err := json.Unmarshal(capture.uploaded[capture.result.EvidenceDigest], &record); err != nil {
		t.Fatal(err)
	}
	publication := record.Claims.Package.Publication
	if publication.Invoker != (evidence.Invoker{Service: "operator/local", Principal: "spiffe://execution.internal/operator/local"}) ||
		publication.BuildLogDigest != testLabeledDigest("ee") ||
		!reflect.DeepEqual(publication.PolicyDecisions, []evidence.PolicyDecision{{Rule: "allow", Result: "b"}, {Rule: "allow", Result: "c"}, {Rule: "z", Result: "x"}}) ||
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
	artifactRef := arscontract.ArtifactIdentity{ArtifactDigest: capture.result.ArtifactDigest, ArtifactType: "static-service", IntentDigest: testLabeledDigest("aa")}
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

// A signing failure is 500 publish_failed and uploads nothing.
func TestPublishReportsSigningFailureAs500PublishFailed(t *testing.T) {
	capture, publishErr := publishCaptured(t, operatorTestCaller(), validPublishRequest(), failingSigner{errors.New("signer down")}, http.StatusCreated, http.StatusCreated)
	if publishErr == nil || publishErr.Status != http.StatusInternalServerError || publishErr.Code != "publish_failed" || publishErr.Error() != publishErr.Message {
		t.Fatalf("Publish = %+v, want 500 publish_failed", publishErr)
	}
	if len(capture.uploaded) != 0 || capture.registerCalls != 0 {
		t.Fatalf("a failed signing uploaded %d blobs and registered %d times", len(capture.uploaded), capture.registerCalls)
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
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return config.Config{
		HTTP:          config.HTTPConfig{BindAddress: "127.0.0.1", Port: 0, ReadTimeoutSeconds: 5, WriteTimeoutSeconds: 5, ShutdownTimeoutSeconds: 5},
		TLS:           config.TLSConfig{CertFile: "/etc/ags/tls/server.pem", KeyFile: "/etc/ags/tls/server-key.pem", ClientCAFile: "/etc/ags/tls/client-ca.pem"},
		Security:      config.SecurityConfig{BootstrapIssuerCommonName: "bootstrap-ca"},
		Authorization: config.AuthorizationConfig{AllowedSPIFFEPathPrefixes: []string{"operator/local"}},
		Dependencies:  config.DependenciesConfig{ArtifactRegistry: config.DependencyConfig{BaseURL: "https://ars.test:8443", ServerName: "server.ars.test", ClientCertFile: certFile, ClientKeyFile: keyFile, RootCAFile: certFile, TimeoutSeconds: 7}},
		Signer:        config.SignerConfig{Algorithm: "ed25519", KeyID: "ags-test-signer", PrivateKeyHex: hex.EncodeToString(privateKey.Seed()), PublicKeyHex: hex.EncodeToString(publicKey)},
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
	if service.arsClient.client.Timeout != 7*time.Second || tlsConfig.MinVersion != tls.VersionTLS12 || tlsConfig.ServerName != "server.ars.test" || len(tlsConfig.Certificates) != 1 || tlsConfig.RootCAs == nil || service.signer == nil {
		t.Fatalf("timeout %v, TLS %+v, signer %v", service.arsClient.client.Timeout, tlsConfig, service.signer)
	}
	cfg := testServiceConfig(t, certFile, keyFile)
	cfg.Dependencies.ArtifactRegistry.ClientCertFile = filepath.Join(t.TempDir(), "missing.pem")
	if _, err := NewService(cfg); err == nil || !strings.Contains(err.Error(), "load client certificate") {
		t.Fatalf("NewService with a missing certificate = %v", err)
	}
	cfg = testServiceConfig(t, certFile, keyFile)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Signer.PublicKeyHex = hex.EncodeToString(other.Public().(ed25519.PublicKey))
	if _, err := NewService(cfg); err == nil || !strings.Contains(err.Error(), "does not match private key") {
		t.Fatalf("NewService with mismatched keys = %v", err)
	}
}
