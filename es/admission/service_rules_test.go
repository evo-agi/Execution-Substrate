package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	egscontract "execution-substrate/egs/contract"
	esconfig "execution-substrate/es/config"
	"execution-substrate/es/controlstate"
	"execution-substrate/internal/contracts/runtimeconfig"
)

type ServiceRulesRoundTripFunc func(*http.Request) (*http.Response, error)

func (f ServiceRulesRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func ServiceRulesFailingDependencyClient(t *testing.T, failure error) *dependencyClient {
	t.Helper()
	return &dependencyClient{
		baseURL: mustParseURL(t, "http://dependency.test"),
		client: &http.Client{
			Transport: ServiceRulesRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, failure
			}),
		},
	}
}

func ServiceRulesAssertError(t *testing.T, err *Error, status int, code string, message string) {
	t.Helper()
	if err == nil || err.Status != status || err.Code != code || err.Message != message {
		t.Fatalf("error = %+v, want status=%d code=%s message=%q", err, status, code, message)
	}
}

func ServiceRulesTrustSigner(t *testing.T) (ed25519.PrivateKey, *ed25519Verifier) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate trust signer key: %v", err)
	}
	verifier := &ed25519Verifier{
		algorithm: "ed25519",
		keyID:     "service-rules-egs",
		publicKey: publicKey,
	}
	return privateKey, verifier
}

func ServiceRulesTrustModelResponse(t *testing.T, privateKey ed25519.PrivateKey, keyID string,
	nonce string, trust egscontract.RuntimeTrustPolicy, sequence int64) []byte {
	t.Helper()
	model := egscontract.NoncedTrustModel{
		Format:       egscontract.NoncedTrustModelFormat,
		Nonce:        nonce,
		RuntimeTrust: trust,
		Sequence:     sequence,
	}
	canonical, err := model.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonicalize signed trust model: %v", err)
	}
	response := signedNoncedTrustModelResponse{
		TrustModel: model,
		Algorithm:  "ed25519",
		KeyID:      keyID,
		Signature:  base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
	}
	body, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("encode signed trust model response: %v", err)
	}
	return body
}

type ServiceRulesCloseErrorStore struct {
	controlstate.Store
	closeErr error
}

func (s ServiceRulesCloseErrorStore) Close() error {
	return s.closeErr
}

func TestServiceRulesErrorTextIsMessage(t *testing.T) {
	err := &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "fixed refusal message"}
	if got := err.Error(); got != "fixed refusal message" {
		t.Fatalf("Error.Error() = %q, want %q", got, "fixed refusal message")
	}
}

func TestServiceRulesSPIRESocketPathShapeValidation(t *testing.T) {
	const prefix = "validate execution.spire_workload_api_socket_path: "
	rows := []struct {
		name string
		path string
		want string
	}{
		{name: "empty", path: "", want: prefix + "path is required"},
		{name: "blank", path: " \t ", want: prefix + "path is required"},
		{name: "relative", path: "relative/agent.sock", want: prefix + "path must be absolute"},
		{name: "padded absolute", path: " /var/run/spire/agent.sock ", want: ""},
		{name: "absolute", path: "/var/run/spire/agent.sock", want: ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			err := validateSPIREWorkloadAPISocketPathConfigShape(row.path)
			if row.want == "" {
				if err != nil {
					t.Fatalf("validateSPIREWorkloadAPISocketPathConfigShape(%q): %v", row.path, err)
				}
				return
			}
			if err == nil || err.Error() != row.want {
				t.Fatalf("validateSPIREWorkloadAPISocketPathConfigShape(%q) = %v, want %q", row.path, err, row.want)
			}
		})
	}
}

func TestServiceRulesCloseWithoutTrustFloorIsSafe(t *testing.T) {
	var nilService *Service
	if err := nilService.Close(); err != nil {
		t.Fatalf("nil Service.Close() = %v, want nil", err)
	}
	if err := (&Service{}).Close(); err != nil {
		t.Fatalf("Service.Close() without trust floor = %v, want nil", err)
	}
}

func TestServiceRulesCloseReturnsStoreError(t *testing.T) {
	dir := newTestStateDir(t)
	store, err := controlstate.Open(context.Background(), dir)
	if err != nil {
		t.Fatalf("open installation database: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	want := errors.New("close failed")
	service := &Service{trustFloor: ServiceRulesCloseErrorStore{Store: store, closeErr: want}}
	got := service.Close()
	if !errors.Is(got, want) {
		t.Fatalf("Service.Close() = %v, want %v", got, want)
	}
}

func TestServiceRulesValidatePrepareRequest(t *testing.T) {
	base := newPreparedArtifactFixture(t).prepareRequest()
	rows := []struct {
		name        string
		nilRequest  bool
		edit        func(*PrepareRequest)
		wantMessage string
	}{
		{name: "nil request", nilRequest: true, wantMessage: "request body is required"},
		{name: "blank request schema defaults", edit: func(req *PrepareRequest) {
			req.SchemaVersion = " \t "
		}},
		{name: "blank invocation schema defaults", edit: func(req *PrepareRequest) {
			req.Invocation.SchemaVersion = "\n "
		}},
		{name: "sync mode accepted", edit: func(req *PrepareRequest) { req.Mode = ExecutionModeSync }},
		{name: "unknown mode refused", edit: func(req *PrepareRequest) { req.Mode = "other" },
			wantMessage: "mode must be sync or async"},
		{name: "negative timeout refused", edit: func(req *PrepareRequest) { req.TimeoutSeconds = -1 },
			wantMessage: "timeout_seconds must be non-negative"},
		{name: "zero timeout accepted", edit: func(req *PrepareRequest) { req.TimeoutSeconds = 0 }},
		{name: "zero cpu refused", edit: func(req *PrepareRequest) {
			req.Resources = &ExecutionResources{CPU: 0, MemoryMB: 10}
		}, wantMessage: "resources.cpu must be greater than 0"},
		{name: "negative cpu refused", edit: func(req *PrepareRequest) {
			req.Resources = &ExecutionResources{CPU: -1, MemoryMB: 10}
		}, wantMessage: "resources.cpu must be greater than 0"},
		{name: "minimum resources accepted", edit: func(req *PrepareRequest) {
			req.Resources = &ExecutionResources{CPU: 1, MemoryMB: 10}
		}},
		{name: "low memory refused", edit: func(req *PrepareRequest) {
			req.Resources = &ExecutionResources{CPU: 1, MemoryMB: 9}
		}, wantMessage: "resources.memory_mb must be at least 10, the least memory Nomad registers a task with"},
		{name: "whitespace output id refused", edit: func(req *PrepareRequest) {
			req.Invocation.OutputID = " \t "
		}, wantMessage: "invocation.output_id is required"},
		{name: "missing output id refused", edit: func(req *PrepareRequest) {
			req.Invocation.OutputID = ""
		}, wantMessage: "invocation.output_id is required"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			req := base
			if row.edit != nil {
				row.edit(&req)
			}
			var err *Error
			if row.nilRequest {
				err = validatePrepareRequest(nil)
			} else {
				err = validatePrepareRequest(&req)
			}
			if row.wantMessage == "" {
				if err != nil {
					t.Fatalf("validatePrepareRequest(%s) = %+v, want nil", row.name, err)
				}
				if row.name == "blank request schema defaults" && req.SchemaVersion != "v1" {
					t.Fatalf("blank request schema version = %q, want v1", req.SchemaVersion)
				}
				if row.name == "blank invocation schema defaults" && req.Invocation.SchemaVersion != "v1" {
					t.Fatalf("blank invocation schema version = %q, want v1", req.Invocation.SchemaVersion)
				}
				return
			}
			ServiceRulesAssertError(t, err, http.StatusBadRequest, codeInvalidRequest, row.wantMessage)
		})
	}
}

func TestServiceRulesValidateInvocationAgainstManifest(t *testing.T) {
	baseManifest := Manifest{
		ArtifactDigest: labeledDigest("aa"),
		RuntimeInterface: RuntimeInterface{
			EnvironmentVariables: []string{"ALLOWED_ENV"},
			MountTargets:         []string{"/execution/mounts/config"},
		},
	}
	baseInvocation := ArtifactInvocation{
		ArtifactDigest: baseManifest.ArtifactDigest,
		OutputID:       "result",
		Env:            map[string]string{"ALLOWED_ENV": "1"},
		Mounts: []RuntimeMount{{
			Source:     MountSource{ArtifactDigest: labeledDigest("bb")},
			TargetPath: "/execution/mounts/config",
			ReadOnly:   true,
		}},
	}
	rows := []struct {
		name        string
		edit        func(*ArtifactInvocation, *Manifest)
		wantStatus  int
		wantCode    string
		wantMessage string
	}{
		{name: "manifest digest mismatch", edit: func(_ *ArtifactInvocation, manifest *Manifest) {
			manifest.ArtifactDigest = labeledDigest("cc")
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "artifact digest mismatch between request and manifest"},
		{name: "100 argv entries accepted", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Argv = make([]string, 100)
		}},
		{name: "101 argv entries refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Argv = make([]string, 101)
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.argv exceeds the maximum supported count"},
		{name: "argv template opener refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Argv = []string{"ok", "${x}"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.argv " + nomadEvaluatedText},
		{name: "argv byte order mark refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Argv = []string{"\ufeffx"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.argv " + nomadRewrittenText},
		{name: "argv non NFC refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Argv = []string{"e\u0301"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.argv " + nomadRewrittenText},
		{name: "argv unassigned code point refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Argv = []string{"\u0378"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.argv " + nomadRewrittenText},
		{name: "argv invalid UTF-8 refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Argv = []string{"a\xffb"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.argv " + nomadRewrittenText},
		{name: "output id template opener refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.OutputID = "${x}"
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.output_id " + nomadEvaluatedText},
		{name: "env key template opener refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Env = map[string]string{"${KEY}": "x"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.env " + nomadEvaluatedText},
		{name: "env value template opener refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Env = map[string]string{"ALLOWED_ENV": "%{x}"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "invocation.env " + nomadEvaluatedText},
		{name: "env key not portable refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Env = map[string]string{"BAD-KEY": "x"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: `environment key must be ASCII letters, digits and underscores, not starting with a digit: "BAD-KEY"`},
		{name: "reserved env key refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Env = map[string]string{"PATH": "/bin"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "environment key is reserved for runtime identity or control-plane use: PATH"},
		{name: "undeclared env key refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Env = map[string]string{"OTHER": "1"}
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "environment key is not allowed by the runtime interface: OTHER"},
		{name: "padded declared env key accepted", edit: func(invocation *ArtifactInvocation, manifest *Manifest) {
			manifest.RuntimeInterface.EnvironmentVariables = []string{" ALLOWED_ENV "}
			invocation.Env = map[string]string{"ALLOWED_ENV": "1"}
		}},
		{name: "undeclared mount target refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Mounts[0].TargetPath = "/execution/mounts/other"
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "mount target_path is not declared by the runtime interface: /execution/mounts/other"},
		{name: "writable mount refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Mounts[0].ReadOnly = false
		}, wantStatus: http.StatusBadRequest, wantCode: codeInvalidRequest,
			wantMessage: "mount read_only must be true in this execution slice"},
		{name: "overlapping mount targets refused", edit: func(invocation *ArtifactInvocation, _ *Manifest) {
			invocation.Mounts = append(invocation.Mounts, RuntimeMount{
				Source:     MountSource{ArtifactDigest: labeledDigest("bb")},
				TargetPath: "/execution/mounts/config/sub",
				ReadOnly:   true,
			})
		}, wantStatus: http.StatusConflict, wantCode: codeMountConflict,
			wantMessage: "mount target paths must not overlap"},
		{name: "padded declared mount target accepted", edit: func(invocation *ArtifactInvocation, manifest *Manifest) {
			manifest.RuntimeInterface.MountTargets = []string{" /execution/mounts/config "}
			invocation.Mounts[0].TargetPath = "/execution/mounts/config"
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			manifest := baseManifest
			invocation := baseInvocation
			invocation.Env = make(map[string]string, len(baseInvocation.Env))
			for key, value := range baseInvocation.Env {
				invocation.Env[key] = value
			}
			invocation.Mounts = append([]RuntimeMount(nil), baseInvocation.Mounts...)
			if row.edit != nil {
				row.edit(&invocation, &manifest)
			}
			err := validateInvocationAgainstManifest(invocation, manifest)
			if row.wantMessage == "" {
				if err != nil {
					t.Fatalf("validateInvocationAgainstManifest(%s) = %+v, want nil", row.name, err)
				}
				return
			}
			ServiceRulesAssertError(t, err, row.wantStatus, row.wantCode, row.wantMessage)
		})
	}
}

func TestServiceRulesNomadKeepsDriverStringWithoutUnicodeTable(t *testing.T) {
	assigned := nomadNormalizationAssigned
	nomadNormalizationAssigned = nil
	t.Cleanup(func() {
		nomadNormalizationAssigned = assigned
	})
	if !nomadKeepsDriverString("plain-ascii") {
		t.Fatal("ASCII driver string was refused without an assigned-code-point table")
	}
	if nomadKeepsDriverString("caf\u00e9") {
		t.Fatal("non-ASCII driver string was accepted without an assigned-code-point table")
	}
	if nomadKeepsDriverString("\u0080") {
		t.Fatal("U+0080 was accepted without an assigned-code-point table")
	}
}

func TestServiceRulesASCIIUpperFoldsOnlyASCIILetters(t *testing.T) {
	input := "aZ09_\x7f\u00e9\u017f"
	want := "AZ09_\x7f\u00e9\u017f"
	if got := asciiUpper(input); got != want {
		t.Fatalf("asciiUpper(%q) = %q, want %q", input, got, want)
	}
}

func TestServiceRulesReservedEnvironmentKeyLookup(t *testing.T) {
	rows := []struct {
		key  string
		want bool
	}{
		{key: "", want: false},
		{key: "   ", want: false},
		{key: " PATH ", want: true},
		{key: "PATH", want: true},
		{key: "path", want: true},
		{key: "ld_preload", want: true},
		{key: "XLD_PRELOAD", want: false},
		{key: "FOO_INSECURE_SKIP_VERIFY", want: true},
		{key: "INSECURE_SKIP_VERIFY_NOTE", want: false},
		{key: "\u017fHELL", want: false},
		{key: "APP_MODE", want: false},
	}
	for _, row := range rows {
		if got := isReservedRuntimeEnvKey(row.key); got != row.want {
			t.Errorf("isReservedRuntimeEnvKey(%q) = %t, want %t", row.key, got, row.want)
		}
	}
}

func TestServiceRulesEnforceTrustModel(t *testing.T) {
	digest := labeledDigest("ab")
	otherDigest := labeledDigest("cd")
	t.Run("allowed signer after another allowed signer", func(t *testing.T) {
		trust := egscontract.RuntimeTrustPolicy{
			SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"other", "signer"}},
		}
		if err := enforceTrustModel(trust, "signer", digest); err != nil {
			t.Fatalf("enforceTrustModel allowed second signer = %+v, want nil", err)
		}
	})
	t.Run("disallowed signer refused", func(t *testing.T) {
		trust := egscontract.RuntimeTrustPolicy{
			SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"other"}},
		}
		err := enforceTrustModel(trust, "signer", digest)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeSignerNotAllowed,
			"provenance signer is not allowed by the TrustModel")
	})
	t.Run("revoked signer after another refused", func(t *testing.T) {
		trust := egscontract.RuntimeTrustPolicy{
			SignerPolicy: egscontract.SignerPolicy{
				AllowedSigners: []string{"signer"},
				RevokedSigners: []string{"other", "signer"},
			},
		}
		err := enforceTrustModel(trust, "signer", digest)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeSignerRevoked,
			"provenance signer is revoked by the TrustModel")
	})
	t.Run("revoked artifact after another refused", func(t *testing.T) {
		trust := egscontract.RuntimeTrustPolicy{
			SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"signer"}},
			ArtifactPolicy: egscontract.ArtifactPolicy{
				RevokedArtifacts: []string{otherDigest, digest},
			},
		}
		err := enforceTrustModel(trust, "signer", digest)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeArtifactRevoked,
			"artifact is revoked by the TrustModel")
	})
}

func TestServiceRulesFetchArtifactDiscoveryRecordMappings(t *testing.T) {
	digest := labeledDigest("a1")
	t.Run("transport failure", func(t *testing.T) {
		service := Service{arsClient: ServiceRulesFailingDependencyClient(t, errors.New("transport failed"))}
		_, err := service.fetchArtifactDiscoveryRecord(context.Background(), digest)
		ServiceRulesAssertError(t, err, http.StatusServiceUnavailable, codeArtifactEvidenceUnavailable,
			"artifact discovery read failed")
	})
	rows := []struct {
		name        string
		body        string
		wantStatus  int
		wantCode    string
		wantMessage string
	}{
		{name: "artifact not found", body: `{"error":"artifact not found"}`,
			wantStatus: http.StatusNotFound, wantCode: codeArtifactEvidenceNotFound,
			wantMessage: "artifact evidence not found"},
		{name: "artifact data not registered", body: `{"error":"artifact data not registered"}`,
			wantStatus: http.StatusNotFound, wantCode: codeArtifactEvidenceNotFound,
			wantMessage: "artifact evidence not found"},
		{name: "padded error text", body: `{"error":"  artifact not found \t"}`,
			wantStatus: http.StatusNotFound, wantCode: codeArtifactEvidenceNotFound,
			wantMessage: "artifact evidence not found"},
		{name: "extension field in not found", body: `{"error":"artifact not found","extension":true}`,
			wantStatus: http.StatusNotFound, wantCode: codeArtifactEvidenceNotFound,
			wantMessage: "artifact evidence not found"},
		{name: "unrecognised error text", body: `{"error":"blob not found"}`,
			wantStatus: http.StatusServiceUnavailable, wantCode: codeArtifactEvidenceUnavailable,
			wantMessage: "artifact evidence is unavailable"},
		{name: "malformed error body", body: `{"error":`,
			wantStatus: http.StatusServiceUnavailable, wantCode: codeArtifactEvidenceUnavailable,
			wantMessage: "artifact evidence is unavailable"},
	}
	for _, row := range rows {
		t.Run("not found "+row.name, func(t *testing.T) {
			service := Service{arsClient: newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/artifacts/"+digest+"/discovery" {
					t.Errorf("unexpected discovery path %q", r.URL.Path)
				}
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(row.body))
			}))}
			_, err := service.fetchArtifactDiscoveryRecord(context.Background(), digest)
			ServiceRulesAssertError(t, err, row.wantStatus, row.wantCode, row.wantMessage)
		})
	}
	for _, status := range []int{http.StatusInternalServerError, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			service := Service{arsClient: newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))}
			_, err := service.fetchArtifactDiscoveryRecord(context.Background(), digest)
			ServiceRulesAssertError(t, err, http.StatusServiceUnavailable, codeArtifactEvidenceUnavailable,
				"artifact evidence is unavailable")
		})
	}
}

func TestServiceRulesFetchArtifactEvidenceBlobMappings(t *testing.T) {
	t.Run("transport failure", func(t *testing.T) {
		service := Service{arsClient: ServiceRulesFailingDependencyClient(t, errors.New("transport failed"))}
		_, err := service.fetchArtifactEvidenceBlob(context.Background(), labeledDigest("aa"), labeledDigest("bb"))
		ServiceRulesAssertError(t, err, http.StatusServiceUnavailable, codeArtifactEvidenceUnavailable,
			"artifact evidence read failed")
	})
}

func TestServiceRulesPrepareArtifactFromDiscoveryBindings(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	service := fixture.service()
	request := fixture.prepareRequest()
	t.Run("discovery artifact digest mismatch", func(t *testing.T) {
		discovery := fixture.discovery
		discovery.Artifact.ArtifactDigest = labeledDigest("99")
		_, err := service.prepareArtifactFromDiscovery(request, fixture.trustModel, discoveredArtifact{
			discovery: discovery,
			evidence:  fixture.evidence,
		})
		ServiceRulesAssertError(t, err, http.StatusBadRequest, codeInvalidRequest,
			"artifact digest mismatch between request and artifact discovery")
	})
	t.Run("evidence artifact digest mismatch", func(t *testing.T) {
		evidence := fixture.evidence
		evidence.Claims.Package.Identity.ArtifactDigest = labeledDigest("99")
		_, err := service.prepareArtifactFromDiscovery(request, fixture.trustModel, discoveredArtifact{
			discovery: fixture.discovery,
			evidence:  evidence,
		})
		ServiceRulesAssertError(t, err, http.StatusBadRequest, codeInvalidRequest,
			"artifact digest mismatch between request and artifact evidence")
	})
	t.Run("output id mismatch", func(t *testing.T) {
		mismatch := request
		mismatch.Invocation.OutputID = "other"
		_, err := service.prepareArtifactFromDiscovery(mismatch, fixture.trustModel, discoveredArtifact{
			discovery: fixture.discovery,
			evidence:  fixture.evidence,
		})
		ServiceRulesAssertError(t, err, http.StatusBadRequest, codeInvalidRequest,
			"output_id does not match artifact evidence")
	})

}

func TestServiceRulesPrepareArtifactFromEvidenceRecordBindings(t *testing.T) {
	fixture := newPreparedArtifactFixture(t)
	service := fixture.service()
	identity := fixture.evidence.Claims.Package.Identity
	t.Run("padded discovery fields accepted", func(t *testing.T) {
		discovery := fixture.discovery
		discovery.Artifact.ArtifactDigest = " " + identity.ArtifactDigest + " "
		discovery.Artifact.ArtifactType = " " + identity.ArtifactType + " "
		discovery.Artifact.IntentDigest = " " + identity.IntentDigest + " "
		discovery.Payload.Digest = " " + identity.PayloadDigest + " "
		artifact, err := service.prepareArtifactFromEvidenceRecord(fixture.trustModel, discovery, fixture.evidence)
		if err != nil {
			t.Fatalf("prepareArtifactFromEvidenceRecord(padded) = %+v, want nil", err)
		}
		if artifact.payloadDigest != identity.PayloadDigest || artifact.targetPlatform != "docker" || !artifact.networkAccess {
			t.Fatalf("prepared artifact = %+v, want trimmed payload digest, docker platform and network access", artifact)
		}
		if artifact.manifest.ArtifactDigest != identity.ArtifactDigest ||
			artifact.manifest.ArtifactType != identity.ArtifactType ||
			artifact.manifest.IntentDigest != identity.IntentDigest {
			t.Fatalf("manifest = %+v, want identity fields of evidence", artifact.manifest)
		}
		if artifact.trustSubject.artifactDigest != identity.ArtifactDigest ||
			artifact.trustSubject.signerKeyID != fixture.evidence.Seal.KeyID ||
			artifact.trustSubject.mount {
			t.Fatalf("trust subject = %+v, want main artifact subject with seal key", artifact.trustSubject)
		}
	})
	t.Run("evidence artifact digest mismatch", func(t *testing.T) {
		discovery := fixture.discovery
		discovery.Artifact.ArtifactDigest = labeledDigest("99")
		_, err := service.prepareArtifactFromEvidenceRecord(fixture.trustModel, discovery, fixture.evidence)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeArtifactEvidenceInvalid,
			"artifact evidence does not match the requested artifact digest")
	})
	t.Run("artifact type mismatch", func(t *testing.T) {
		discovery := fixture.discovery
		discovery.Artifact.ArtifactType = "other-type"
		_, err := service.prepareArtifactFromEvidenceRecord(fixture.trustModel, discovery, fixture.evidence)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeArtifactEvidenceInvalid,
			"artifact discovery artifact type does not match artifact evidence")
	})
	t.Run("intent digest mismatch", func(t *testing.T) {
		discovery := fixture.discovery
		discovery.Artifact.IntentDigest = labeledDigest("99")
		_, err := service.prepareArtifactFromEvidenceRecord(fixture.trustModel, discovery, fixture.evidence)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeArtifactEvidenceInvalid,
			"artifact discovery intent digest does not match artifact evidence")
	})
	t.Run("payload digest mismatch", func(t *testing.T) {
		discovery := fixture.discovery
		discovery.Payload.Digest = labeledDigest("99")
		_, err := service.prepareArtifactFromEvidenceRecord(fixture.trustModel, discovery, fixture.evidence)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeArtifactEvidenceInvalid,
			"artifact discovery payload reference does not match artifact evidence")
	})
	t.Run("structural evidence invalid", func(t *testing.T) {
		evidence := fixture.evidence
		evidence.Claims.SchemaVersion = ""
		_, err := service.prepareArtifactFromEvidenceRecord(fixture.trustModel, fixture.discovery, evidence)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeArtifactEvidenceInvalid,
			"artifact evidence is structurally invalid")
	})
	t.Run("signature verification failure", func(t *testing.T) {
		evidence := fixture.evidence
		evidence.Seal.Signature = base64.StdEncoding.EncodeToString([]byte("not a valid signature"))
		_, err := service.prepareArtifactFromEvidenceRecord(fixture.trustModel, fixture.discovery, evidence)
		ServiceRulesAssertError(t, err, http.StatusForbidden, codeArtifactEvidenceInvalid,
			"artifact evidence signature verification failed")
	})
}

func TestServiceRulesFetchWorkloadZoneVaultConfigMappings(t *testing.T) {
	t.Run("transport failure", func(t *testing.T) {
		service := Service{arsClient: ServiceRulesFailingDependencyClient(t, errors.New("transport failed"))}
		ref := runtimeconfig.WorkloadZoneVaultConfigRef{Digest: labeledDigest("a4")}
		_, err := service.fetchWorkloadZoneVaultConfig(context.Background(), ref)
		ServiceRulesAssertError(t, err, http.StatusServiceUnavailable, codeWorkloadZoneVaultUnavailable,
			"artifact registry workload-zone vault blob read failed")
	})
	t.Run("invalid config refused as unavailable", func(t *testing.T) {
		body := []byte(`{"vault_config":{"address":"http://bad","auth_mount":"","auth_role":"","jwt_audience":""}}`)
		service := Service{arsClient: newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(body)
		}))}
		ref := runtimeconfig.WorkloadZoneVaultConfigRef{Digest: digestBytes(body)}
		_, err := service.fetchWorkloadZoneVaultConfig(context.Background(), ref)
		ServiceRulesAssertError(t, err, http.StatusServiceUnavailable, codeWorkloadZoneVaultUnavailable,
			"artifact registry workload-zone vault blob was invalid")
	})
	t.Run("padded config fields are normalized", func(t *testing.T) {
		body := []byte(`{"vault_config":{"address":" https://vault.internal:8200 ","auth_mount":" jwt ","auth_role":" execution ","jwt_audience":" vault "}}`)
		service := Service{arsClient: newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(body)
		}))}
		ref := runtimeconfig.WorkloadZoneVaultConfigRef{Digest: digestBytes(body)}
		config, err := service.fetchWorkloadZoneVaultConfig(context.Background(), ref)
		if err != nil {
			t.Fatalf("fetchWorkloadZoneVaultConfig(padded) = %+v, want nil", err)
		}
		if config.Address != "https://vault.internal:8200" || config.AuthMount != "jwt" ||
			config.AuthRole != "execution" || config.JWTAudience != "vault" {
			t.Fatalf("normalized vault config = %+v, want trimmed fields", config)
		}
	})
	t.Run("padded reference digest sends no request", func(t *testing.T) {
		log := newARSRequestLog()
		service := newARSBlobTestService(t, log, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(validWorkloadZoneVaultConfigBlob))
		})
		ref := runtimeconfig.WorkloadZoneVaultConfigRef{Digest: " " + testWorkloadZoneVaultConfigDigest}
		_, err := service.fetchWorkloadZoneVaultConfig(context.Background(), ref)
		ServiceRulesAssertError(t, err, http.StatusServiceUnavailable, codeWorkloadZoneVaultUnavailable,
			"artifact registry workload-zone vault blob is unavailable")
		if log.requests() != 0 {
			t.Fatalf("padded reference digest sent %d ARS requests, want 0", log.requests())
		}
	})
}

func TestServiceRulesFetchVerifiedNoncedTrustModelRequiresClientAndVerifier(t *testing.T) {
	privateKey, verifier := ServiceRulesTrustSigner(t)
	trust := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"signer"}},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get(egscontract.NoncedTrustModelNonceParameter)
		_, _ = w.Write(ServiceRulesTrustModelResponse(t, privateKey, verifier.keyID, nonce, trust, 1))
	})
	withoutClient := &Service{trustModelVerifier: verifier, egsClient: &dependencyClient{}}
	if _, _, err := withoutClient.fetchVerifiedNoncedTrustModel(context.Background()); err == nil {
		t.Fatal("fetchVerifiedNoncedTrustModel succeeded without an EGS HTTP client")
	}
	withoutVerifier := &Service{
		egsClient:          newResolvedPlanDependencyClient(t, handler),
		trustModelVerifier: nil,
	}
	if _, _, err := withoutVerifier.fetchVerifiedNoncedTrustModel(context.Background()); err == nil {
		t.Fatal("fetchVerifiedNoncedTrustModel succeeded without a trust model verifier")
	}
}

func TestServiceRulesFetchVerifiedNoncedTrustModelReportsContextTimeout(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() {
		close(release)
	})
	_, verifier := ServiceRulesTrustSigner(t)
	service := &Service{trustModelVerifier: verifier}
	service.egsClient = &dependencyClient{
		baseURL: mustParseURL(t, server.URL),
		client:  &http.Client{Timeout: 100 * time.Millisecond},
	}
	_, _, err := service.fetchVerifiedNoncedTrustModel(context.Background())
	if err == nil || !strings.HasSuffix(err.Error(), "context deadline exceeded") {
		t.Fatalf("fetchVerifiedNoncedTrustModel() = %v, want context deadline exceeded", err)
	}
}

func TestServiceRulesAcceptTrustModelKeepsHeldListsAtSameSequence(t *testing.T) {
	trust := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{AllowedSigners: []string{"a", "b"}},
	}
	digest, err := trustListsDigest(trust)
	if err != nil {
		t.Fatalf("trustListsDigest: %v", err)
	}
	service := &Service{}
	service.setTrustFloor(controlstate.Floor{Value: 5, Digest: digest, DigestKnown: true, Revision: 1})
	accepted := snapshotRuntimeTrustModel(trust)
	service.trustModel = &accepted
	service.trustModelSequence = 5
	if err := service.acceptTrustModel(context.Background(), trust, 5); err != nil {
		t.Fatalf("acceptTrustModel(same sequence) = %v, want nil", err)
	}
	if service.trustModel != &accepted {
		t.Fatalf("acceptTrustModel replaced held lists at the same sequence: %+v", *service.trustModel)
	}
}

func TestServiceRulesAcceptTrustModelSnapshotsServedLists(t *testing.T) {
	trust := egscontract.RuntimeTrustPolicy{
		SignerPolicy: egscontract.SignerPolicy{
			AllowedSigners: []string{"signer"},
			RevokedSigners: []string{"revoked"},
		},
		ArtifactPolicy: egscontract.ArtifactPolicy{
			RevokedArtifacts: []string{labeledDigest("aa")},
		},
	}
	service := &Service{}
	if err := service.acceptTrustModel(context.Background(), trust, 1); err != nil {
		t.Fatalf("acceptTrustModel() = %v, want nil", err)
	}
	trust.SignerPolicy.AllowedSigners[0] = "mutated"
	trust.SignerPolicy.RevokedSigners[0] = "mutated"
	trust.ArtifactPolicy.RevokedArtifacts[0] = "mutated"
	stored := service.trustModel
	if stored.SignerPolicy.AllowedSigners[0] != "signer" ||
		stored.SignerPolicy.RevokedSigners[0] != "revoked" ||
		stored.ArtifactPolicy.RevokedArtifacts[0] != labeledDigest("aa") {
		t.Fatalf("held trust lists saw a later caller mutation: %+v", *stored)
	}
}

func TestServiceRulesInitializeRecordsTrustModelOwner(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	startFresh(f.service)
	f.egs.serveAt(f.trust, 4)
	if err := f.service.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize() = %v, want nil", err)
	}
	if !f.service.trustModelVerified || f.service.trustModelOwner != f.service {
		t.Fatalf("Initialize left verified=%t ownerOwns=%t", f.service.trustModelVerified, f.service.trustModelOwner == f.service)
	}
	if sequence, lists := f.held(); sequence != 4 || lists != canonicalTrust(t, f.trust) {
		t.Fatalf("held sequence %d lists %s, want sequence 4 and served lists", sequence, lists)
	}
}

func TestServiceRulesCheckReady(t *testing.T) {
	rows := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{name: "healthy and ready", status: http.StatusOK, body: `{"status":"healthy","ready":true}`, want: true},
		{name: "healthy but not ready", status: http.StatusOK, body: `{"status":"healthy","ready":false}`},
		{name: "ready but degraded", status: http.StatusOK, body: `{"status":"degraded","ready":true}`},
		{name: "extension field allowed", status: http.StatusOK, body: `{"status":"healthy","ready":true,"extension":1}`, want: true},
		{name: "malformed payload", status: http.StatusOK, body: `{"status":`},
		{name: "non-200 healthy body", status: http.StatusServiceUnavailable, body: `{"status":"healthy","ready":true}`},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			client := newArtifactRegistryTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(row.status)
				_, _ = w.Write([]byte(row.body))
			}))
			if got := client.checkReady(context.Background()); got != row.want {
				t.Fatalf("checkReady(%s) = %t, want %t", row.name, got, row.want)
			}
		})
	}
}

func TestServiceRulesNewEd25519VerifierAndVerifyDetached(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	cfg := esconfig.SignerVerifierConfig{
		Algorithm:    "ed25519",
		KeyID:        " service-rules-key ",
		PublicKeyHex: " " + hex.EncodeToString(publicKey) + "\n",
	}
	verifier, err := newEd25519Verifier(cfg)
	if err != nil {
		t.Fatalf("newEd25519Verifier() = %v, want nil", err)
	}
	if verifier.algorithm != "ed25519" || verifier.keyID != "service-rules-key" ||
		!bytes.Equal(verifier.publicKey, publicKey) {
		t.Fatalf("newEd25519Verifier() = %+v, want trimmed key id, ed25519 algorithm and configured key", verifier)
	}
	canonical := []byte(`{"signed":"bytes"}`)
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical))
	if err := verifier.verifyDetached(canonical, " service-rules-key ", " ed25519 ", signature); err != nil {
		t.Fatalf("verifyDetached(valid) = %v, want nil", err)
	}
	if err := verifier.verifyDetached(canonical, "service-rules-key", "ed25519", " "+signature+" "); err != nil {
		t.Fatalf("verifyDetached(padded signature) = %v, want nil", err)
	}
	if err := verifier.verifyDetached(canonical, "other-key", "ed25519", signature); err == nil {
		t.Fatal("verifyDetached accepted another signing key id")
	}
	if err := verifier.verifyDetached(canonical, "service-rules-key", "rsa", signature); err == nil {
		t.Fatal("verifyDetached accepted another signing algorithm")
	}
	if err := verifier.verifyDetached(canonical, "service-rules-key", "ed25519", "not-base64!"); err == nil {
		t.Fatal("verifyDetached accepted a malformed signature encoding")
	}
	if err := verifier.verifyDetached(canonical, "service-rules-key", "ed25519", signature+"!"); err == nil {
		t.Fatal("verifyDetached accepted a valid signature with trailing non-base64 characters")
	}
	otherSignature := base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte("other bytes")))
	if err := verifier.verifyDetached(canonical, "service-rules-key", "ed25519", otherSignature); err == nil {
		t.Fatal("verifyDetached accepted a signature over other bytes")
	}
	badCfg := cfg
	badCfg.KeyID = "bad-key"
	badCfg.PublicKeyHex = "zz"
	if _, err := newEd25519Verifier(badCfg); err == nil {
		t.Fatal("newEd25519Verifier accepted an invalid public key")
	}
}

func TestServiceRulesNewDependencyClientValidation(t *testing.T) {
	workspace := physicalTestTempDir(t)
	cfg := newExecutionRootStartupTestConfig(t, filepath.Join(workspace, "stage"), filepath.Join(workspace, "results"))
	base := cfg.Dependencies.ArtifactRegistry
	t.Run("valid client", func(t *testing.T) {
		client, err := newDependencyClient(base, "artifact-registry")
		if err != nil {
			t.Fatalf("newDependencyClient() = %v, want nil", err)
		}
		if client.dependencyName != "artifact-registry" || client.baseURL.String() != base.BaseURL {
			t.Fatalf("client = %+v, want dependency name and base URL from config", client)
		}
		if client.client.Timeout != time.Duration(base.TimeoutSeconds)*time.Second {
			t.Fatalf("client timeout = %v, want %v", client.client.Timeout, time.Duration(base.TimeoutSeconds)*time.Second)
		}
	})
	t.Run("missing client certificate", func(t *testing.T) {
		bad := base
		bad.ClientCertFile = filepath.Join(t.TempDir(), "missing-client.pem")
		if _, err := newDependencyClient(bad, "artifact-registry"); err == nil || !strings.Contains(err.Error(), "load client certificate") {
			t.Fatalf("newDependencyClient(missing client certificate) = %v", err)
		}
	})
	t.Run("missing root CA", func(t *testing.T) {
		bad := base
		bad.RootCAFile = filepath.Join(t.TempDir(), "missing-ca.pem")
		if _, err := newDependencyClient(bad, "artifact-registry"); err == nil || !strings.Contains(err.Error(), "read root ca") {
			t.Fatalf("newDependencyClient(missing root CA) = %v", err)
		}
	})
	t.Run("invalid root CA PEM", func(t *testing.T) {
		caPath := filepath.Join(t.TempDir(), "bad-ca.pem")
		if err := os.WriteFile(caPath, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		bad := base
		bad.RootCAFile = caPath
		if _, err := newDependencyClient(bad, "artifact-registry"); err == nil || !strings.Contains(err.Error(), "append root ca") {
			t.Fatalf("newDependencyClient(invalid root CA) = %v", err)
		}
	})
	t.Run("invalid base URL", func(t *testing.T) {
		bad := base
		bad.BaseURL = "http://[::1"
		if _, err := newDependencyClient(bad, "artifact-registry"); err == nil || !strings.Contains(err.Error(), "parse base url") {
			t.Fatalf("newDependencyClient(invalid base URL) = %v", err)
		}
	})
}

func TestServiceRulesDependencyClientRequiresTLS12(t *testing.T) {
	workspace := physicalTestTempDir(t)
	cfg := newExecutionRootStartupTestConfig(t, filepath.Join(workspace, "stage"), filepath.Join(workspace, "results"))
	base := cfg.Dependencies.ArtifactRegistry
	certificate, err := tls.LoadX509KeyPair(base.ClientCertFile, base.ClientKeyFile)
	if err != nil {
		t.Fatalf("load fixture certificate: %v", err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"healthy","ready":true}`))
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		},
	}
	server.StartTLS()
	defer server.Close()
	base.BaseURL = server.URL
	client, err := newDependencyClient(base, "artifact-registry")
	if err != nil {
		t.Fatalf("newDependencyClient() = %v, want nil", err)
	}
	response, requestErr := client.get(context.Background(), "/health")
	if requestErr == nil {
		_ = response.Body.Close()
		t.Fatal("dependency client accepted a TLS 1.1-only server")
	}
}

func TestServiceRulesDependencyClientQueryEncoding(t *testing.T) {
	var calls int
	var method, path, query string
	client := newResolvedPlanDependencyClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		method = r.Method
		path = r.URL.Path
		query = r.URL.RawQuery
		_, _ = w.Write([]byte(`{}`))
	}))
	response, err := client.getWithQuery(context.Background(), "/v1/artifacts/../health", url.Values{
		"nonce": {"a&b=c %"},
	})
	if err != nil {
		t.Fatalf("getWithQuery() = %v, want nil", err)
	}
	_ = response.Body.Close()
	if calls != 1 || method != http.MethodGet || path != "/v1/health" || query != "nonce=a%26b%3Dc+%25" {
		t.Fatalf("request = %s %s?%s calls=%d, want GET /v1/health?nonce=a%%26b%%3Dc+%%25 calls=1", method, path, query, calls)
	}
	if _, err := client.getWithQuery(context.Background(), "//v1//health", nil); err != nil {
		t.Fatalf("getWithQuery(double slash path) = %v, want nil", err)
	}
	if calls != 2 || path != "/v1/health" || query != "" {
		t.Fatalf("cleaned request path = %q query = %q, want /v1/health and empty query", path, query)
	}
	invalid := &dependencyClient{
		baseURL: &url.URL{Scheme: "http", Host: "bad host"},
		client:  &http.Client{},
	}
	invalidResponse, invalidErr := invalid.getWithQuery(context.Background(), "/health", nil)
	if invalidErr == nil || invalidResponse != nil {
		t.Fatalf("invalid base URL request = response:%v err:%v, want request construction error", invalidResponse != nil, invalidErr)
	}
}

func ServiceRulesJSONPayloadOfSize(t *testing.T, size int) []byte {
	t.Helper()
	prefix := []byte(`{"value":"`)
	suffix := []byte(`"}`)
	if size < len(prefix)+len(suffix) {
		t.Fatalf("JSON payload size %d is too small", size)
	}
	body := append([]byte(nil), prefix...)
	body = append(body, bytes.Repeat([]byte("a"), size-len(prefix)-len(suffix))...)
	body = append(body, suffix...)
	return body
}

func TestServiceRulesBoundedJSONResponseLimits(t *testing.T) {
	limit := int(maxDependencyJSONResponseBytes)
	exact := ServiceRulesJSONPayloadOfSize(t, limit)
	over := ServiceRulesJSONPayloadOfSize(t, limit+1)
	for name, decode := range map[string]func(*http.Response, any) error{
		"strict":     decodeBoundedJSONResponse,
		"compatible": decodeBoundedCompatibleJSONResponse,
	} {
		t.Run(name, func(t *testing.T) {
			var exactPayload struct {
				Value string `json:"value"`
			}
			response := &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(exact)),
				ContentLength: int64(len(exact)),
			}
			if err := decode(response, &exactPayload); err != nil {
				t.Fatalf("decode exact-limit body = %v, want nil", err)
			}
			if len(exactPayload.Value) != limit-len(`{"value":""}`) {
				t.Fatalf("decoded exact-limit value length = %d, want %d", len(exactPayload.Value), limit-len(`{"value":""}`))
			}
			var overPayload struct {
				Value string `json:"value"`
			}
			response = &http.Response{
				StatusCode:    http.StatusOK,
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(over)),
				ContentLength: int64(len(over)),
			}
			if err := decode(response, &overPayload); err == nil {
				t.Fatal("decode accepted a body one byte over the response limit")
			}
		})
	}
}

func TestServiceRulesNewServiceRejectsInvalidRuntimeSupportBinary(t *testing.T) {
	workspace := physicalTestTempDir(t)
	stage := filepath.Join(workspace, "stage")
	results := filepath.Join(workspace, "results")
	if err := os.Mkdir(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := newExecutionRootStartupTestConfig(t, stage, results)
	cfg.Execution.RuntimeSupportBinary = physicalTestTempDir(t)
	service, err := NewService(cfg)
	if err == nil || service != nil {
		t.Fatalf("NewService(directory runtime support) = service:%v err:%v, want refusal", service != nil, err)
	}
	if !strings.Contains(err.Error(), "validate execution.runtime_support_binary") {
		t.Fatalf("NewService(directory runtime support) error = %v, want runtime support validation refusal", err)
	}
	store, openErr := controlstate.Open(context.Background(), cfg.State.Dir)
	if openErr != nil {
		t.Fatalf("state database stayed locked after refused startup: %v", openErr)
	}
	if closeErr := store.Close(); closeErr != nil {
		t.Fatalf("close state database after refusal: %v", closeErr)
	}
}

func TestServiceRulesNewServiceNormalizesVaultConfigReference(t *testing.T) {
	workspace := physicalTestTempDir(t)
	stage := filepath.Join(workspace, "stage")
	results := filepath.Join(workspace, "results")
	if err := os.Mkdir(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := newExecutionRootStartupTestConfig(t, stage, results)
	cfg.RuntimeConfig.WorkloadZoneVaultConfigRef.Digest = " \t" + testWorkloadZoneVaultConfigDigest + " "
	service, err := NewService(cfg)
	if err != nil || service == nil {
		t.Fatalf("NewService(padded vault digest) = service:%v err:%v, want service", service != nil, err)
	}
	t.Cleanup(func() {
		_ = service.Close()
	})
	if service.workloadZoneVaultConfigRef.Digest != testWorkloadZoneVaultConfigDigest {
		t.Fatalf("workloadZoneVaultConfigRef = %q, want %q", service.workloadZoneVaultConfigRef.Digest, testWorkloadZoneVaultConfigDigest)
	}
}

func TestServiceRulesPrepareTrustModelUnavailableMessage(t *testing.T) {
	f := newAdmissionTrustFixture(t)
	_ = captureLog(t)
	f.egs.failing(true)
	err := f.prepare()
	ServiceRulesAssertError(t, err, http.StatusServiceUnavailable, "trust_model_unavailable", "trust model is unavailable")
}

type ServiceRulesProfileChangingPolicy struct {
	service *Service
}

func (ServiceRulesProfileChangingPolicy) RequiredInputClasses(AdmissionPolicyContext) []AdmissionPolicyInputClass {
	return nil
}

func (p ServiceRulesProfileChangingPolicy) Evaluate(context.Context, AdmissionPolicyContext) AdmissionPolicyDecision {
	p.service.cfg.Execution.RuntimeProfiles.ControlPlaneNormalShell.Enabled = false
	return AllowAdmissionPolicyDecision()
}

func TestServiceRulesPrepareRechecksRuntimeProfileAfterAdmission(t *testing.T) {
	fixture, payload := signedStaticScriptFixture(t)
	service, _, _ := newAdmissionTestService(t, fixture)
	service.cfg.Execution.RuntimeProfiles.ControlPlaneNormalShell.Enabled = true
	service.admissionPolicyEvaluator = ServiceRulesProfileChangingPolicy{service: service}
	service.arsClient = newResolvedPlanDependencyClient(t, newSignedPayloadHandler(t, fixture, payload))
	request := fixture.prepareRequest()
	request.Invocation.Annotations = map[string]string{
		runtimeProfileAnnotationKey: runtimeProfileControlPlaneNormalShell,
	}
	result, err := service.Prepare(testCallerContext(), request)
	ServiceRulesAssertError(t, err, http.StatusBadRequest, codeUnsupportedRuntimeProfile,
		"runtime profile control-plane-normal-shell/v1 is not enabled")
	if result.Success {
		t.Fatalf("Prepare result = %+v, want unsuccessful refusal", result)
	}
}

func TestServiceRulesRecheckTrustBeforeRegisterDefectiveSubjects(t *testing.T) {
	f := newTrustRecheckFixture(t)
	err := f.service.recheckTrustBeforeRegister(testCallerContext(), nil)
	ServiceRulesAssertError(t, err, http.StatusInternalServerError, codeSubmissionFailed, "execution submission failed")
	if reads := f.egs.count(); reads != 0 {
		t.Fatalf("defective trust recheck read EGS %d times, want 0", reads)
	}
}
