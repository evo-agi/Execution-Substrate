package publish

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"execution-substrate/ags/config"
	"execution-substrate/ags/sign"
	arscontract "execution-substrate/ars/contract"
	evidencev1 "execution-substrate/internal/contracts/evidence/v1"
	"execution-substrate/internal/observability"
)

const (
	codeInvalidRequest   = "invalid_request"
	codePublishFailed    = "publish_failed"
	codeDependencyError  = "artifact_registry_unavailable"
	codePublishForbidden = "publish_forbidden"
	codeArtifactConflict = "artifact_fact_conflict"
	builderServiceName   = "artifact-governance"
)

var labeledSHA256DigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type Service struct {
	cfg       config.Config
	arsClient *dependencyClient
	signer    sign.Signer
}

type dependencyClient struct {
	baseURL *url.URL
	client  *http.Client
}

type dependencyHealthResponse struct {
	Status string `json:"status"`
	Ready  bool   `json:"ready"`
}

type blobUpload struct {
	digest string
	data   []byte
}

func NewService(cfg config.Config) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	arsClient, err := newDependencyClient(cfg.Dependencies.ArtifactRegistry)
	if err != nil {
		return nil, fmt.Errorf("build artifact registry client: %w", err)
	}

	signer, err := sign.NewEd25519Signer(cfg.Signer.KeyID, cfg.Signer.PrivateKeyHex, cfg.Signer.PublicKeyHex)
	if err != nil {
		return nil, err
	}

	return &Service{
		cfg:       cfg,
		arsClient: arsClient,
		signer:    signer,
	}, nil
}

func (s *Service) Health(ctx context.Context) HealthSnapshot {
	return HealthSnapshot{
		ArtifactRegistryHealthy: s.arsClient.checkReady(ctx),
		SignerReady:             s.signer != nil,
	}
}

func (s *Service) Publish(ctx context.Context, caller CallerIdentity, req PublishRequest) (PublishResult, *Error) {
	validation, validationErr := validatePublishRequest(caller, &req)
	if validationErr != nil {
		return PublishResult{}, validationErr
	}

	payloadDigest := digestBytes(validation.payloadBytes)
	identity, err := evidencev1.NewArtifactIdentity(
		payloadDigest,
		strings.TrimSpace(req.Artifact.ArtifactType),
		strings.TrimSpace(req.Artifact.IntentDigest),
		validation.invoker.Principal,
	)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: "derive artifact identity failed"}
	}
	artifactDigest := identity.ArtifactDigest

	manifest := Manifest{
		ArtifactDigest:   artifactDigest,
		ArtifactType:     strings.TrimSpace(req.Artifact.ArtifactType),
		IntentDigest:     strings.TrimSpace(req.Artifact.IntentDigest),
		RuntimeInterface: req.Admission.Runtime,
	}

	metadata := DerivationMetadata{
		DerivationSpecDigest: strings.TrimSpace(req.Admission.Derivation.DerivationSpecDigest),
		OutputID:             strings.TrimSpace(req.Admission.Derivation.OutputID),
	}

	evidence, err := s.buildArtifactEvidence(identity, manifest, metadata, req, validation.invoker)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: err.Error()}
	}

	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: "marshal manifest failed"}
	}
	evidenceBytes, err := json.Marshal(evidence)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: "marshal artifact evidence failed"}
	}
	evidenceDigest := digestBytes(evidenceBytes)
	manifestDigest := digestBytes(manifestBytes)
	artifactRef := arscontract.ArtifactIdentity{
		ArtifactDigest: artifactDigest,
		ArtifactType:   manifest.ArtifactType,
		IntentDigest:   manifest.IntentDigest,
	}
	discovery := arscontract.ArtifactDiscovery{
		SchemaVersion: arscontract.ArtifactDiscoverySchemaVersion,
		Artifact:      artifactRef,
		Evidence: arscontract.ArtifactBlobRef{
			Digest:    evidenceDigest,
			MediaType: "application/json",
		},
		Payload: arscontract.ArtifactBlobRef{
			Digest:    payloadDigest,
			MediaType: "application/octet-stream",
		},
	}
	discoveryBytes, err := json.Marshal(discovery)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: "marshal artifact discovery failed"}
	}
	discoveryDigest := digestBytes(discoveryBytes)

	descriptor := arscontract.ArtifactDescriptor{
		SchemaVersion: arscontract.ArtifactDescriptorSchemaVersion,
		Artifact:      artifactRef,
		Package: arscontract.ArtifactPackage{
			Evidence: discovery.Evidence,
			Payload:  discovery.Payload,
			Supporting: []arscontract.ArtifactSupportRef{
				{
					Name:      "manifest",
					Digest:    manifestDigest,
					MediaType: "application/json",
				},
			},
		},
	}
	descriptorBytes, err := json.Marshal(descriptor)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: "marshal artifact descriptor failed"}
	}
	descriptorDigest := digestBytes(descriptorBytes)

	uploads := []blobUpload{
		{digest: payloadDigest, data: validation.payloadBytes},
		{digest: evidenceDigest, data: evidenceBytes},
		{digest: manifestDigest, data: manifestBytes},
		{digest: discoveryDigest, data: discoveryBytes},
		{digest: descriptorDigest, data: descriptorBytes},
	}

	for _, upload := range uploads {
		if err := s.arsClient.putBlob(ctx, upload.digest, upload.data); err != nil {
			return PublishResult{}, &Error{Status: http.StatusServiceUnavailable, Code: codeDependencyError, Message: err.Error()}
		}
	}

	if err := s.arsClient.registerArtifact(ctx, arscontract.RegisterArtifactRequest{
		DiscoveryDigest:  discoveryDigest,
		DescriptorDigest: descriptorDigest,
	}); err != nil {
		return PublishResult{}, registrationError(artifactDigest, err)
	}

	return PublishResult{
		Published:        true,
		ArtifactDigest:   artifactDigest,
		DiscoveryDigest:  discoveryDigest,
		DescriptorDigest: descriptorDigest,
		EvidenceDigest:   evidenceDigest,
		ManifestDigest:   manifestDigest,
		PayloadDigest:    payloadDigest,
	}, nil
}

// registrationError is the publish error for a registration the artifact
// registry did not accept. Only the registry's answer that its index
// already holds this artifact digest with a different discovery or
// descriptor record (409, arscontract.ArtifactAlreadyRegisteredError, for
// this digest) is a conflict about this artifact: it gets its own status and
// code, and a retry or a readiness check cannot help. The registration
// route's other 409 answers are about a referenced blob (missing, not
// matching its digest, or not JSON), a storage failure like every other
// failure, which keeps the dependency error.
func registrationError(artifactDigest string, err error) *Error {
	var refused *registryStatusError
	if errors.As(err, &refused) && refused.alreadyRegistered(artifactDigest) {
		return &Error{
			Status: http.StatusConflict,
			Code:   codeArtifactConflict,
			Message: fmt.Sprintf(
				"artifact %s is already registered with different evidence or manifest; the artifact registry keeps the first registration of an artifact digest, which is derived from the payload, the artifact type, the intent digest and the publisher, so only your own earlier publication of this artifact can conflict: publish the variant under its own intent digest",
				artifactDigest,
			),
		}
	}
	return &Error{Status: http.StatusServiceUnavailable, Code: codeDependencyError, Message: err.Error()}
}

func (s *Service) buildArtifactEvidence(
	identity evidencev1.ArtifactIdentity,
	manifest Manifest,
	metadata DerivationMetadata,
	req PublishRequest,
	invoker InvokerInfo,
) (evidencev1.ArtifactEvidence, error) {
	record := evidencev1.ArtifactEvidence{
		Claims: evidencev1.Claims{
			SchemaVersion: evidencev1.Version,
			Package: evidencev1.PackageClaims{
				Identity: identity,
				Publication: evidencev1.Publication{
					BuilderService: builderServiceName,
					Invoker: evidencev1.Invoker{
						Service:   invoker.Service,
						Principal: invoker.Principal,
					},
					PolicyDecisions: toEvidencePolicyDecisions(normalizePolicyDecisions(req.Publication.PolicyDecisions)),
					BuildLogDigest:  strings.TrimSpace(req.Publication.BuildLogDigest),
				},
			},
			Admission: evidencev1.AdmissionClaims{
				Authorization: evidencev1.AuthorizationClaims{
					Derivation: evidencev1.DerivationAuthorization{
						DerivationSpecDigest: metadata.DerivationSpecDigest,
						OutputID:             metadata.OutputID,
					},
				},
				Execution: evidencev1.ExecutionClaims{
					Runtime: evidencev1.ExecutionRuntime{
						EnvironmentVariables: cloneStringsPreserveShape(manifest.RuntimeInterface.EnvironmentVariables),
						RequiredCapabilities: cloneStringsPreserveShape(manifest.RuntimeInterface.RequiredCapabilities),
						MountTargets:         cloneStringsPreserveShape(manifest.RuntimeInterface.MountTargets),
					},
					Workload: evidencev1.ExecutionWorkload{
						TargetPlatform: strings.TrimSpace(req.Admission.Workload.TargetPlatform),
					},
					Access: evidencev1.ExecutionAccess{
						NetworkAccess: req.Admission.Access.NetworkAccess,
					},
				},
			},
		},
	}

	canonical, err := record.CanonicalBytes()
	if err != nil {
		return evidencev1.ArtifactEvidence{}, err
	}
	signature, err := s.signer.SignDetached(canonical)
	if err != nil {
		return evidencev1.ArtifactEvidence{}, err
	}
	record.Seal = evidencev1.NewSeal(canonical, s.signer.KeyID(), s.signer.Algorithm(), signature)
	return record, nil
}

type publishValidation struct {
	payloadBytes []byte
	invoker      InvokerInfo
}

func validatePublishRequest(caller CallerIdentity, req *PublishRequest) (publishValidation, *Error) {
	if req == nil {
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "request body is required"}
	}

	invoker, authErr := expectedInvokerForCaller(caller)
	if authErr != nil {
		return publishValidation{}, authErr
	}

	payloadBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.ArtifactPayloadB64))
	if err != nil {
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "artifact_payload_b64 must be valid base64"}
	}
	if strings.TrimSpace(req.Artifact.ArtifactType) == "" {
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "artifact.artifact_type is required"}
	}
	if !isLabeledSHA256Digest(req.Artifact.IntentDigest) {
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "artifact.intent_digest must be a labeled sha256 digest"}
	}
	if !isLabeledSHA256Digest(req.Publication.BuildLogDigest) {
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "publication.build_log_digest must be a labeled sha256 digest"}
	}
	if !isLabeledSHA256Digest(req.Admission.Derivation.DerivationSpecDigest) {
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "admission.derivation.derivation_spec_digest must be a labeled sha256 digest"}
	}
	if strings.TrimSpace(req.Admission.Derivation.OutputID) == "" {
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "admission.derivation.output_id is required"}
	}
	if targetPlatform := strings.TrimSpace(req.Admission.Workload.TargetPlatform); targetPlatform != "" && targetPlatform != "docker" {
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: "admission.workload.target_platform must be empty or docker"}
	}

	return publishValidation{
		payloadBytes: payloadBytes,
		invoker:      invoker,
	}, nil
}

func expectedInvokerForCaller(caller CallerIdentity) (InvokerInfo, *Error) {
	service := strings.TrimSpace(caller.Path)
	principal := strings.TrimSpace(caller.SPIFFEID)
	if service == "" || principal == "" {
		return InvokerInfo{}, &Error{Status: http.StatusForbidden, Code: codePublishForbidden, Message: "caller not authorized for artifact publication"}
	}
	return InvokerInfo{
		Service:   service,
		Principal: principal,
	}, nil
}

func newDependencyClient(cfg config.DependencyConfig) (*dependencyClient, error) {
	certificate, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}

	rootPEM, err := os.ReadFile(cfg.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("read root ca: %w", err)
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("append root ca: no valid certificates found")
	}

	baseURL, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse dependency url: %w", err)
	}

	client := &http.Client{
		Timeout: time.Duration(cfg.TimeoutSeconds) * time.Second,
		Transport: observability.WrapRoundTripper(builderServiceName, "artifact-registry", true, &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{certificate},
				RootCAs:      rootCAs,
				ServerName:   cfg.ServerName,
			},
		}),
	}

	return &dependencyClient{
		baseURL: baseURL,
		client:  client,
	}, nil
}

func (c *dependencyClient) checkReady(ctx context.Context) bool {
	requestCtx, cancel := context.WithTimeout(ctx, c.client.Timeout)
	defer cancel()

	response, err := c.get(requestCtx, "/health")
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false
	}
	var payload dependencyHealthResponse
	decoder := json.NewDecoder(response.Body)
	if err := decoder.Decode(&payload); err != nil {
		return false
	}
	return payload.Status == "healthy" && payload.Ready
}

func (c *dependencyClient) putBlob(ctx context.Context, digest string, data []byte) error {
	requestURL := c.baseURL.ResolveReference(&url.URL{Path: "/v1/blobs/" + digest})
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, requestURL.String(), bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("build blob upload request: %w", err)
	}

	response, err := c.client.Do(request)
	if err != nil {
		return fmt.Errorf("upload blob %s: %w", digest, err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		return fmt.Errorf("upload blob %s: unexpected status %d body=%s", digest, response.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *dependencyClient) registerArtifact(ctx context.Context, requestBody arscontract.RegisterArtifactRequest) error {
	payload, err := json.Marshal(requestBody)
	if err != nil {
		return fmt.Errorf("marshal register request: %w", err)
	}

	requestURL := c.baseURL.ResolveReference(&url.URL{Path: "/v1/artifacts:register"})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL.String(), strings.NewReader(string(payload)))
	if err != nil {
		return fmt.Errorf("build register request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")

	response, err := c.client.Do(request)
	if err != nil {
		return fmt.Errorf("register discovery %s: %w", requestBody.DiscoveryDigest, err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		return &registryStatusError{
			operation: "register discovery " + requestBody.DiscoveryDigest,
			status:    response.StatusCode,
			body:      strings.TrimSpace(string(body)),
		}
	}
	return nil
}

// registryStatusError is an artifact registry answer with an unexpected
// HTTP status, as opposed to a request that never got an answer.
type registryStatusError struct {
	operation string
	status    int
	body      string
}

// alreadyRegistered reports whether the registry answered that its index
// already holds artifactDigest with other digests: status 409 and a body
// whose error is arscontract.ArtifactAlreadyRegisteredError and whose
// artifact digest is artifactDigest.
func (e *registryStatusError) alreadyRegistered(artifactDigest string) bool {
	if e.status != http.StatusConflict {
		return false
	}
	var answer arscontract.ArtifactErrorResponse
	if err := json.Unmarshal([]byte(e.body), &answer); err != nil {
		return false
	}
	return answer.Error == arscontract.ArtifactAlreadyRegisteredError && answer.ArtifactDigest == artifactDigest
}

func (e *registryStatusError) Error() string {
	return fmt.Sprintf("%s: unexpected status %d body=%s", e.operation, e.status, e.body)
}

func (c *dependencyClient) get(ctx context.Context, path string) (*http.Response, error) {
	requestURL := c.baseURL.ResolveReference(&url.URL{Path: path})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return nil, err
	}
	return c.client.Do(request)
}

func decodeJSON(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("trailing data after first JSON document")
	}
	return nil
}

func normalizePolicyDecisions(decisions []PolicyDecision) []PolicyDecision {
	normalized := append([]PolicyDecision(nil), decisions...)
	sort.Slice(normalized, func(i, j int) bool {
		if normalized[i].Rule == normalized[j].Rule {
			return normalized[i].Result < normalized[j].Result
		}
		return normalized[i].Rule < normalized[j].Rule
	})
	return normalized
}

func cloneStringsPreserveShape(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string{}, values...)
}

func toEvidencePolicyDecisions(decisions []PolicyDecision) []evidencev1.PolicyDecision {
	normalized := make([]evidencev1.PolicyDecision, 0, len(decisions))
	for _, decision := range decisions {
		normalized = append(normalized, evidencev1.PolicyDecision{
			Rule:   decision.Rule,
			Result: decision.Result,
		})
	}
	return normalized
}

func digestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func isLabeledSHA256Digest(value string) bool {
	return labeledSHA256DigestPattern.MatchString(strings.TrimSpace(value))
}
