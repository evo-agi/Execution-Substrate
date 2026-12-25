package admission_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/es/admission"
	esapi "execution-substrate/es/api"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/internal/callerauth/callerauthtest"
	"execution-substrate/internal/contracts/runtimeconfig"
)

const (
	testVanishedAllocationRunID          = "run-0123456789abcdef"
	testVanishedAllocationJobID          = "exec-run-0123456789abcdef"
	testVanishedAllocationID             = "alloc-1"
	testVanishedAllocationCaller         = "spiffe://execution.internal/operator/local"
	testVanishedAllocationCallerPath     = "operator/local"
	testVanishedAllocationToken          = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	testVanishedAllocationServerName     = "server.global.nomad"
	testVanishedAllocationPrivateBody    = "private-vanished-allocation-provider-body"
	testVanishedAllocationStagedResult   = "finished\n"
	testVanishedAllocationJobModifyIndex = 11
)

type testVanishedAllocationRequestRecorder struct {
	mu    sync.Mutex
	paths []string
}

func (recorder *testVanishedAllocationRequestRecorder) recordVanishedAllocationRequest(request *http.Request) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	recorder.paths = append(recorder.paths, request.URL.Path)
}

func (recorder *testVanishedAllocationRequestRecorder) testVanishedAllocationRequestPaths() []string {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	return append([]string(nil), recorder.paths...)
}

func (recorder *testVanishedAllocationRequestRecorder) testVanishedAllocationRequestCount(path string) int {
	count := 0
	for _, recorded := range recorder.testVanishedAllocationRequestPaths() {
		if recorded == path {
			count++
		}
	}
	return count
}

func testVanishedAllocationNomadHandler(
	t *testing.T,
	jobStatus string,
	allocationStatus int,
	recorder *testVanishedAllocationRequestRecorder,
) http.Handler {
	t.Helper()
	return testVanishedAllocationNomadHandlerWithAllocationDetail(t, jobStatus, allocationStatus, recorder, nil)
}

func testVanishedAllocationNomadHandlerWithAllocationDetail(
	t *testing.T,
	jobStatus string,
	allocationStatus int,
	recorder *testVanishedAllocationRequestRecorder,
	allocationDetail func(http.ResponseWriter),
) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if recorder != nil {
			recorder.recordVanishedAllocationRequest(request)
		}
		if request.Method != http.MethodGet {
			t.Errorf("vanished allocation Nomad method = %s, want GET", request.Method)
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		switch request.URL.Path {
		case "/v1/job/" + testVanishedAllocationJobID:
			body := `{"ID":"` + testVanishedAllocationJobID + `","Status":"` + jobStatus + `","ModifyIndex":` +
				strconv.Itoa(testVanishedAllocationJobModifyIndex) + `,"Meta":{"execution_substrate.run_submitter":"` +
				testVanishedAllocationCaller + `"}}`
			_, _ = w.Write([]byte(body))
		case "/v1/job/" + testVanishedAllocationJobID + "/allocations":
			_, _ = w.Write([]byte(`[{"ID":"` + testVanishedAllocationID + `","ModifyIndex":20}]`))
		case "/v1/allocation/" + testVanishedAllocationID:
			if allocationDetail != nil {
				allocationDetail(w)
				return
			}
			w.WriteHeader(allocationStatus)
			body := `{"ID":"` + testVanishedAllocationID + `","ClientStatus":"complete","ModifyIndex":99,` +
				`"TaskStates":{"task":{"State":"dead","Events":[{"Type":"Terminated","ExitCode":42}]}},` +
				`"UnknownPrivate":"` + testVanishedAllocationPrivateBody + `"}`
			_, _ = w.Write([]byte(body))
		default:
			t.Errorf("unexpected vanished allocation Nomad path %q", request.URL.Path)
			http.Error(w, "unexpected path", http.StatusInternalServerError)
		}
	})
}

type testVanishedAllocationNomadPKI struct {
	caFile      string
	certificate tls.Certificate
	pin         string
}

func newVanishedAllocationNomadPKI(t *testing.T) testVanishedAllocationNomadPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vanished allocation test Nomad CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "nomad-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: testVanishedAllocationServerName},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{testVanishedAllocationServerName, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(serverDER)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return testVanishedAllocationNomadPKI{
		caFile:      caFile,
		certificate: tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey, Leaf: leaf},
		pin:         hex.EncodeToString(pin[:]),
	}
}

func startVanishedAllocationNomadServer(
	t *testing.T,
	handler http.Handler,
	pki testVanishedAllocationNomadPKI,
) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pki.certificate}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func newVanishedAllocationConfig(
	t *testing.T,
	serverURL string,
	pki testVanishedAllocationNomadPKI,
	stagingRoot string,
	resultsRoot string,
) esconfig.Config {
	t.Helper()
	dependencyServer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(dependencyServer.Close)
	certificate := dependencyServer.TLS.Certificates[0]
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	configDir := t.TempDir()
	certificatePath := filepath.Join(configDir, "client.pem")
	privateKeyPath := filepath.Join(configDir, "client-key.pem")
	for path, payload := range map[string][]byte{
		certificatePath: certificatePEM,
		privateKeyPath:  privateKeyPEM,
	} {
		if err := os.WriteFile(path, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runtimeSupportPath := filepath.Join(configDir, "es-runtime-support")
	if err := os.WriteFile(runtimeSupportPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	resultKeyPath := filepath.Join(configDir, "synthetic-result-key")
	if err := os.WriteFile(resultKeyPath, bytes.Repeat([]byte{0x53}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	nomadTokenPath := filepath.Join(configDir, "nomad-token")
	if err := os.WriteFile(nomadTokenPath, []byte(testVanishedAllocationToken+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	publicKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier := esconfig.SignerVerifierConfig{
		Algorithm:    "ed25519",
		KeyID:        "test-signer",
		PublicKeyHex: hex.EncodeToString(publicKey),
	}
	dependency := esconfig.DependencyConfig{
		BaseURL:        dependencyServer.URL,
		ServerName:     "example.com",
		ClientCertFile: certificatePath,
		ClientKeyFile:  privateKeyPath,
		RootCAFile:     certificatePath,
		TimeoutSeconds: 1,
	}
	stateDir := filepath.Join(configDir, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := controlstate.Init(context.Background(), stateDir, 0); err != nil {
		t.Fatal(err)
	}
	return esconfig.Config{
		HTTP: esconfig.HTTPConfig{
			BindAddress:            "127.0.0.1",
			ReadTimeoutSeconds:     1,
			WriteTimeoutSeconds:    1,
			ShutdownTimeoutSeconds: 1,
		},
		TLS: esconfig.TLSConfig{
			CertFile:     certificatePath,
			KeyFile:      privateKeyPath,
			ClientCAFile: certificatePath,
		},
		Security: esconfig.SecurityConfig{BootstrapIssuerCommonName: "test-bootstrap"},
		Authorization: esconfig.AuthorizationConfig{
			AllowedSPIFFEPathPrefixes: []string{testVanishedAllocationCallerPath},
		},
		Dependencies: esconfig.DependenciesConfig{
			ArtifactRegistry:    dependency,
			ExecutionGovernance: dependency,
		},
		RuntimeConfig: esconfig.RuntimeConfigConfig{
			WorkloadZoneVaultConfigRef: runtimeconfig.WorkloadZoneVaultConfigRef{
				Digest: "sha256:" + strings.Repeat("a", 64),
			},
		},
		Verification: esconfig.VerificationConfig{
			TrustModel:              verifier,
			Provenance:              verifier,
			DerivationAttestation:   verifier,
			WorkloadIdentityBinding: verifier,
		},
		WorkloadVaultAuth: esconfig.WorkloadVaultAuthConfig{DefaultMode: esconfig.WorkloadVaultAuthModeVaultIdentityJWT},
		Nomad: esconfig.NomadConfig{
			BaseURL:          serverURL,
			ServerName:       testVanishedAllocationServerName,
			RootCAFile:       pki.caFile,
			ServerSPKISHA256: pki.pin,
			Datacenter:       "dc1",
			TimeoutSeconds:   1,
			TokenFile:        nomadTokenPath,
		},
		Execution: esconfig.ExecutionConfig{
			StagingRootDir:             stagingRoot,
			ResultsRootDir:             resultsRoot,
			RetainedResultAuth:         esconfig.RetainedResultAuthConfig{StoreID: "test_store", KeyID: "test_key", KeyFile: resultKeyPath},
			BaseImage:                  "alpine:3.20",
			RuntimeSupportBinary:       runtimeSupportPath,
			SPIREWorkloadAPISocketPath: filepath.Join(configDir, "spire", "spire-agent.sock"),
		},
		State: esconfig.StateConfig{Dir: stateDir},
	}
}

func newVanishedAllocationService(
	t *testing.T,
	handler http.Handler,
) (*admission.Service, string, string) {
	t.Helper()
	physicalTemp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stagingRoot := filepath.Join(physicalTemp, "staging")
	resultsRoot := filepath.Join(physicalTemp, "results")
	for _, root := range []string{stagingRoot, resultsRoot} {
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(root, os.Getuid(), os.Getgid()); err != nil {
			t.Fatal(err)
		}
	}
	pki := newVanishedAllocationNomadPKI(t)
	server := startVanishedAllocationNomadServer(t, handler, pki)
	cfg := newVanishedAllocationConfig(t, server.URL, pki, stagingRoot, resultsRoot)
	service, err := admission.NewService(cfg)
	if err != nil {
		t.Fatalf("new vanished allocation service: %v", err)
	}
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Errorf("close vanished allocation service: %v", err)
		}
	})
	return service, stagingRoot, resultsRoot
}

func testVanishedAllocationCallerContext(t *testing.T) context.Context {
	t.Helper()
	caller, err := callerauthtest.ConnectionCaller(testVanishedAllocationCaller)
	if err != nil {
		t.Fatalf("vanished allocation caller: %v", err)
	}
	return admission.WithAuthenticatedCaller(context.Background(), caller)
}

func testVanishedAllocationProjection(index uint64) admission.LifecycleProjection {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte("nomad-lifecycle-projection/v1\n"))
	_, _ = hasher.Write([]byte(strconv.FormatUint(index, 10) + "\n"))
	return admission.LifecycleProjection{Source: "nomad", Revision: hex.EncodeToString(hasher.Sum(nil))}
}

func assertVanishedAllocationError(
	t *testing.T,
	got *admission.Error,
	wantStatus int,
	wantCode string,
	wantMessage string,
) {
	t.Helper()
	t.Logf("vanished allocation refusal: %+v", got)
	if got == nil || got.Status != wantStatus || got.Code != wantCode {
		t.Fatalf("vanished allocation refusal = %+v, want status=%d code=%q message=%q", got, wantStatus, wantCode, wantMessage)
	}
	if wantMessage != "" && got.Message != wantMessage {
		t.Fatalf("vanished allocation refusal message = %q, want %q", got.Message, wantMessage)
	}
	if strings.Contains(got.Message, testVanishedAllocationPrivateBody) {
		t.Fatalf("provider body escaped into vanished allocation refusal: %+v", got)
	}
}

func assertVanishedAllocationThreeRequests(t *testing.T, recorder *testVanishedAllocationRequestRecorder) {
	t.Helper()
	want := []string{
		"/v1/job/" + testVanishedAllocationJobID,
		"/v1/job/" + testVanishedAllocationJobID + "/allocations",
		"/v1/allocation/" + testVanishedAllocationID,
	}
	got := recorder.testVanishedAllocationRequestPaths()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vanished allocation Nomad requests = %v, want %v", got, want)
	}
	allocationPath := "/v1/allocation/" + testVanishedAllocationID
	if count := recorder.testVanishedAllocationRequestCount(allocationPath); count != 1 {
		t.Fatalf("vanished allocation detail requests = %d, want 1", count)
	}
}

func seedVanishedAllocationStagedResult(t *testing.T, stagingRoot string, content string) {
	t.Helper()
	runRoot := filepath.Join(stagingRoot, testVanishedAllocationRunID)
	runDir := filepath.Join(runRoot, "run")
	resultDir := filepath.Join(runDir, "result")
	if err := os.MkdirAll(resultDir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{runRoot, runDir, resultDir} {
		if err := os.Chmod(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(dir, os.Getuid(), os.Getgid()); err != nil {
			t.Fatal(err)
		}
	}
	resultPath := filepath.Join(resultDir, "summary.txt")
	if err := os.WriteFile(resultPath, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(resultPath, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
}

func testVanishedAllocationResultEntries(t *testing.T, payload []byte) map[string]string {
	t.Helper()
	gzipReader, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("open vanished allocation result bundle: %v", err)
	}
	tarReader := tar.NewReader(gzipReader)
	entries := map[string]string{}
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read vanished allocation result entry: %v", err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(tarReader)
		if err != nil {
			t.Fatalf("read vanished allocation result file: %v", err)
		}
		entries[header.Name] = string(data)
	}
	if err := gzipReader.Close(); err != nil {
		t.Fatalf("close vanished allocation result bundle: %v", err)
	}
	return entries
}

func TestStatusLogsResultVanishedAllocation404(t *testing.T) {
	for _, jobStatus := range []string{"running", "dead"} {
		for _, operation := range []string{"status", "logs", "result"} {
			t.Run(jobStatus+"/"+operation, func(t *testing.T) {
				recorder := &testVanishedAllocationRequestRecorder{}
				handler := testVanishedAllocationNomadHandler(t, jobStatus, http.StatusNotFound, recorder)
				service, _, _ := newVanishedAllocationService(t, handler)
				ctx := testVanishedAllocationCallerContext(t)
				switch operation {
				case "status":
					result, err := service.Status(ctx, testVanishedAllocationRunID)
					if err != nil {
						t.Fatalf("vanished allocation status failed: %+v", err)
					}
					wantStatus := "submitted"
					wantTerminal := false
					if jobStatus == "dead" {
						wantStatus = "terminal"
						wantTerminal = true
					}
					wantProjection := testVanishedAllocationProjection(testVanishedAllocationJobModifyIndex)
					if !result.Success || result.RunID != testVanishedAllocationRunID || result.Status != wantStatus {
						t.Fatalf("vanished allocation status = %+v, want status %q", result, wantStatus)
					}
					if result.Terminal != wantTerminal || result.ExitCode != nil || result.AuthorityHandoff != nil {
						t.Fatalf("vanished allocation terminal fields = %+v, want terminal=%t", result, wantTerminal)
					}
					if result.LifecycleProjection != wantProjection {
						t.Fatalf("vanished allocation projection = %+v, want %+v", result.LifecycleProjection, wantProjection)
					}
					evidence := result.OutcomeEvidence
					if evidence.Source != "nomad" || evidence.Observation != "nomad_job_projection" ||
						evidence.LifecycleProjection == nil || *evidence.LifecycleProjection != wantProjection ||
						evidence.ProviderTerminalObserved == nil || *evidence.ProviderTerminalObserved != wantTerminal {
						t.Fatalf("vanished allocation status evidence = %+v, want terminal=%t", evidence, wantTerminal)
					}
				case "logs":
					logs, err := service.Logs(ctx, testVanishedAllocationRunID)
					assertVanishedAllocationError(t, err, http.StatusConflict, "logs_unavailable", "execution allocation is not ready")
					if len(logs.Payload) != 0 {
						t.Fatalf("vanished allocation logs returned payload %q", string(logs.Payload))
					}
				case "result":
					bundle, err := service.Result(ctx, testVanishedAllocationRunID)
					if jobStatus == "dead" {
						assertVanishedAllocationError(t, err, http.StatusNotFound, "result_not_found",
							"execution completed without a retained result bundle")
					} else {
						assertVanishedAllocationError(t, err, http.StatusConflict, "result_unavailable", "execution is not terminal")
					}
					if len(bundle.Payload) != 0 {
						t.Fatalf("vanished allocation result returned payload %q", string(bundle.Payload))
					}
				}
				assertVanishedAllocationThreeRequests(t, recorder)
			})
		}
	}
}

func TestStatusLogsResultNomadClosesAllocationDetailConnection(t *testing.T) {
	for _, operation := range []string{"status", "logs"} {
		t.Run(operation, func(t *testing.T) {
			recorder := &testVanishedAllocationRequestRecorder{}
			handler := testVanishedAllocationNomadHandlerWithAllocationDetail(t, "running", http.StatusOK, recorder,
				func(w http.ResponseWriter) {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Errorf("hijack vanished allocation connection: %v", err)
						return
					}
					_ = conn.Close()
				})
			service, _, _ := newVanishedAllocationService(t, handler)
			ctx := testVanishedAllocationCallerContext(t)
			switch operation {
			case "status":
				result, err := service.Status(ctx, testVanishedAllocationRunID)
				assertVanishedAllocationError(t, err, http.StatusServiceUnavailable, "execution_runtime_unavailable",
					"execution runtime is unavailable")
				if result != (admission.ExecutionStatusResult{}) {
					t.Fatalf("vanished allocation connection loss returned status %+v", result)
				}
			case "logs":
				logs, err := service.Logs(ctx, testVanishedAllocationRunID)
				assertVanishedAllocationError(t, err, http.StatusServiceUnavailable, "execution_runtime_unavailable",
					"execution runtime is unavailable")
				if len(logs.Payload) != 0 || logs.OutcomeEvidence != (admission.ExecutionOutcomeEvidence{}) {
					t.Fatalf("vanished allocation connection loss returned logs %+v", logs)
				}
			}
			paths := recorder.testVanishedAllocationRequestPaths()
			if len(paths) < 3 || paths[0] != "/v1/job/"+testVanishedAllocationJobID ||
				paths[1] != "/v1/job/"+testVanishedAllocationJobID+"/allocations" {
				t.Fatalf("vanished allocation connection loss Nomad requests = %v", paths)
			}
			for _, path := range paths[2:] {
				if path != "/v1/allocation/"+testVanishedAllocationID {
					t.Fatalf("vanished allocation connection loss Nomad requests = %v", paths)
				}
			}
		})
	}
}

func TestStatusLogsResultInvalidAllocationDetailResponse(t *testing.T) {
	recorder := &testVanishedAllocationRequestRecorder{}
	handler := testVanishedAllocationNomadHandlerWithAllocationDetail(t, "running", http.StatusOK, recorder,
		func(w http.ResponseWriter) {
			_, _ = w.Write([]byte("not-json\n"))
		})
	service, _, _ := newVanishedAllocationService(t, handler)
	result, err := service.Status(testVanishedAllocationCallerContext(t), testVanishedAllocationRunID)
	assertVanishedAllocationError(t, err, http.StatusServiceUnavailable, "execution_runtime_unavailable",
		"execution runtime returned an invalid allocation response")
	if result != (admission.ExecutionStatusResult{}) {
		t.Fatalf("invalid allocation detail returned status %+v", result)
	}
	assertVanishedAllocationThreeRequests(t, recorder)
}

func TestStatusLogsResultVanishedAllocation500(t *testing.T) {
	for _, jobStatus := range []string{"running", "dead"} {
		for _, operation := range []string{"status", "logs", "result"} {
			t.Run(jobStatus+"/"+operation, func(t *testing.T) {
				recorder := &testVanishedAllocationRequestRecorder{}
				handler := testVanishedAllocationNomadHandler(t, jobStatus, http.StatusInternalServerError, recorder)
				service, _, _ := newVanishedAllocationService(t, handler)
				ctx := testVanishedAllocationCallerContext(t)
				switch operation {
				case "status":
					result, err := service.Status(ctx, testVanishedAllocationRunID)
					assertVanishedAllocationError(t, err, http.StatusServiceUnavailable, "execution_runtime_unavailable",
						"execution runtime returned status 500")
					if result.Success || result.RunID != "" || result.Status != "" {
						t.Fatalf("vanished allocation status error returned data %+v", result)
					}
				case "logs":
					logs, err := service.Logs(ctx, testVanishedAllocationRunID)
					assertVanishedAllocationError(t, err, http.StatusServiceUnavailable, "execution_runtime_unavailable",
						"execution runtime returned status 500")
					if len(logs.Payload) != 0 {
						t.Fatalf("vanished allocation logs error returned payload %q", string(logs.Payload))
					}
				case "result":
					bundle, err := service.Result(ctx, testVanishedAllocationRunID)
					assertVanishedAllocationError(t, err, http.StatusServiceUnavailable, "execution_runtime_unavailable",
						"execution runtime returned status 500")
					if len(bundle.Payload) != 0 {
						t.Fatalf("vanished allocation result error returned payload %q", string(bundle.Payload))
					}
				}
				assertVanishedAllocationThreeRequests(t, recorder)
			})
		}
	}
}

func TestStatusVanishedAllocationCountsThreeNomadRequests(t *testing.T) {
	for _, jobStatus := range []string{"running", "dead"} {
		t.Run(jobStatus, func(t *testing.T) {
			recorder := &testVanishedAllocationRequestRecorder{}
			handler := testVanishedAllocationNomadHandler(t, jobStatus, http.StatusNotFound, recorder)
			service, _, _ := newVanishedAllocationService(t, handler)
			result, err := service.Status(testVanishedAllocationCallerContext(t), testVanishedAllocationRunID)
			if err != nil || !result.Success {
				t.Fatalf("vanished allocation status = %+v, err=%+v", result, err)
			}
			assertVanishedAllocationThreeRequests(t, recorder)
		})
	}
}

func TestStatusVanishedAllocationHTTPRawBody(t *testing.T) {
	recorder := &testVanishedAllocationRequestRecorder{}
	handler := testVanishedAllocationNomadHandler(t, "running", http.StatusNotFound, recorder)
	service, _, _ := newVanishedAllocationService(t, handler)
	server := esapi.NewServer(service, "bootstrap", []string{testVanishedAllocationCallerPath}, func() bool { return true })
	credential := callerauthtest.IssueCredential(t, callerauthtest.RuntimeIssuer, callerauthtest.LeafProfile{},
		testVanishedAllocationCaller)
	response := callerauthtest.ServeConnection(t, server.Handler(), http.MethodGet,
		"/v1/executions/"+testVanishedAllocationRunID+"/status", "", credential)
	if response.Code != http.StatusOK {
		t.Fatalf("vanished allocation HTTP status = %d body=%q", response.Code, response.Body.String())
	}
	revision := testVanishedAllocationProjection(testVanishedAllocationJobModifyIndex).Revision
	wantBody := `{"success":true,"run_id":"` + testVanishedAllocationRunID + `","status":"submitted",` +
		`"lifecycle_projection":{"source":"nomad","revision":"` + revision + `"},` +
		`"outcome_evidence":{"source":"nomad","observation":"nomad_job_projection",` +
		`"lifecycle_projection":{"source":"nomad","revision":"` + revision + `"},` +
		`"provider_terminal_observed":false},"terminal":false}` + "\n"
	if got := response.Body.String(); got != wantBody {
		t.Fatalf("vanished allocation raw status body = %q, want %q", got, wantBody)
	}
	assertVanishedAllocationThreeRequests(t, recorder)
}

func TestResultVanishedAllocationDeadJobRetainsStagedResultAndReusesKeptResult(t *testing.T) {
	recorder := &testVanishedAllocationRequestRecorder{}
	handler := testVanishedAllocationNomadHandler(t, "dead", http.StatusNotFound, recorder)
	service, stagingRoot, _ := newVanishedAllocationService(t, handler)
	seedVanishedAllocationStagedResult(t, stagingRoot, testVanishedAllocationStagedResult)
	ctx := testVanishedAllocationCallerContext(t)
	bundle, err := service.Result(ctx, testVanishedAllocationRunID)
	if err != nil {
		t.Fatalf("vanished allocation dead result failed: %+v", err)
	}
	entries := testVanishedAllocationResultEntries(t, bundle.Payload)
	if entries["summary.txt"] != testVanishedAllocationStagedResult {
		t.Fatalf("vanished allocation result entries = %v, want summary.txt=%q", entries, testVanishedAllocationStagedResult)
	}
	assertVanishedAllocationThreeRequests(t, recorder)
	beforeKept := len(recorder.testVanishedAllocationRequestPaths())
	again, err := service.Result(ctx, testVanishedAllocationRunID)
	if err != nil {
		t.Fatalf("vanished allocation kept result failed: %+v", err)
	}
	if !bytes.Equal(again.Payload, bundle.Payload) {
		t.Fatal("vanished allocation kept result returned different bytes")
	}
	if afterKept := len(recorder.testVanishedAllocationRequestPaths()); afterKept != beforeKept {
		t.Fatalf("vanished allocation kept result asked Nomad again: %d -> %d requests", beforeKept, afterKept)
	}
}

func TestResultVanishedAllocationRunningJobDoesNotRetainStagedResult(t *testing.T) {
	recorder := &testVanishedAllocationRequestRecorder{}
	handler := testVanishedAllocationNomadHandler(t, "running", http.StatusNotFound, recorder)
	service, stagingRoot, resultsRoot := newVanishedAllocationService(t, handler)
	seedVanishedAllocationStagedResult(t, stagingRoot, testVanishedAllocationStagedResult)
	bundle, err := service.Result(testVanishedAllocationCallerContext(t), testVanishedAllocationRunID)
	assertVanishedAllocationError(t, err, http.StatusConflict, "result_unavailable", "execution is not terminal")
	if len(bundle.Payload) != 0 {
		t.Fatalf("vanished allocation running result returned payload %q", string(bundle.Payload))
	}
	if _, statErr := os.Stat(filepath.Join(resultsRoot, testVanishedAllocationRunID)); !os.IsNotExist(statErr) {
		t.Fatalf("vanished allocation running result created retained directory: %v", statErr)
	}
	assertVanishedAllocationThreeRequests(t, recorder)
}
