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
	"log"
	"net"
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
	"execution-substrate/internal/contracts/evidence"
	"execution-substrate/internal/observability"
)

const (
	codeInvalidRequest   = "invalid_request"
	codePublishFailed    = "publish_failed"
	codeDependencyError  = "artifact_registry_unavailable"
	codePublishForbidden = "publish_forbidden"
	codeArtifactConflict = "artifact_fact_conflict"
	codeRequestTooLarge  = "request_too_large"
	builderServiceName   = "artifact-governance"

	publishOutOfTimeNotRegisteredMessage = "AGS ran out of time before this publish sent its registration, so this publish registered nothing: " +
		"publish the same request again"
	publishOutOfTimeUnknownMessage = "AGS ran out of time while it waited for the answer to the registration, so it does not know " +
		"whether the artifact is registered: publish the same request again"

	// maxRegistryAnswerBytes is the most AGS reads of any answer body from
	// the artifact registry: its health answer and its refusals of an upload
	// or a registration. ARS's answers are a few hundred bytes; a longer one
	// is cut there, so a registry that answers without end cannot make AGS
	// buffer it.
	maxRegistryAnswerBytes = 64 << 10

	// MaxMetadataBytes is the most AGS accepts of a publish request's parts
	// other than its payload, its artifact, publication and admission,
	// together and as sent, white space included. AGS signs all of them into
	// the artifact's evidence, which may be no longer than
	// arscontract.MaxJSONBlobBytes. DecodeRequest refuses longer parts before
	// it decodes them, so what AGS builds from them stays a small multiple of
	// this bound.
	MaxMetadataBytes = arscontract.MaxJSONBlobBytes

	// maxRequestFramingBytes is the room a publish request has besides its
	// payload's base64 and its other parts: their four keys, the punctuation
	// between them and white space around them.
	maxRequestFramingBytes = 4 << 10

	// MaxRequestBytes is the most AGS reads of a publish request: room for a
	// payload of arscontract.MaxBlobBytes in base64 (padded, four bytes for
	// every three), MaxMetadataBytes for the other parts, and
	// maxRequestFramingBytes for the rest.
	MaxRequestBytes = (arscontract.MaxBlobBytes+2)/3*4 + MaxMetadataBytes + maxRequestFramingBytes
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
	name   string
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
	identity, err := evidence.NewArtifactIdentity(
		payloadDigest,
		strings.TrimSpace(req.Artifact.ArtifactType),
		req.Artifact.IntentDigest,
		validation.invoker.Principal,
	)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: "derive artifact identity failed"}
	}
	artifactDigest := identity.ArtifactDigest

	manifest := Manifest{
		ArtifactDigest:   artifactDigest,
		ArtifactType:     strings.TrimSpace(req.Artifact.ArtifactType),
		IntentDigest:     req.Artifact.IntentDigest,
		RuntimeInterface: req.Admission.Runtime,
	}

	metadata := DerivationMetadata{
		DerivationSpecDigest: req.Admission.Derivation.DerivationSpecDigest,
		OutputID:             strings.TrimSpace(req.Admission.Derivation.OutputID),
	}

	artifactEvidence, err := s.buildArtifactEvidence(identity, manifest, metadata, req, validation.invoker)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: err.Error()}
	}

	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return PublishResult{}, &Error{Status: http.StatusInternalServerError, Code: codePublishFailed, Message: "marshal manifest failed"}
	}
	evidenceBytes, err := json.Marshal(artifactEvidence)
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

	jsonBlobs := []blobUpload{
		{name: "evidence", digest: evidenceDigest, data: evidenceBytes},
		{name: "manifest", digest: manifestDigest, data: manifestBytes},
		{name: "discovery record", digest: discoveryDigest, data: discoveryBytes},
		{name: "descriptor", digest: descriptorDigest, data: descriptorBytes},
	}
	uploads := append([]blobUpload{{name: "payload", digest: payloadDigest, data: validation.payloadBytes}}, jsonBlobs...)

	// The artifact registry stores no blob longer than
	// arscontract.MaxBlobBytes, and ES reads no evidence or discovery record
	// longer than arscontract.MaxJSONBlobBytes, so AGS uploads nothing of a
	// publish with a longer payload or a longer JSON blob.
	if int64(len(validation.payloadBytes)) > arscontract.MaxBlobBytes {
		return PublishResult{}, payloadTooLarge(len(validation.payloadBytes))
	}
	for _, blob := range jsonBlobs {
		if int64(len(blob.data)) > arscontract.MaxJSONBlobBytes {
			return PublishResult{}, jsonBlobTooLarge(blob)
		}
	}

	for _, upload := range uploads {
		if ownTimeOver(ctx) {
			return PublishResult{}, publishOutOfTime(ctx, "the upload of blob "+upload.digest, false, nil)
		}
		if err := s.arsClient.putBlob(ctx, upload.digest, upload.data); err != nil {
			if refused, ok := ownTimeOverAnswer(ctx, err); ok {
				return PublishResult{}, publishOutOfTime(ctx, "the upload of blob "+upload.digest, false, refused)
			}
			if ownTimeOverRequest(ctx, err) {
				return PublishResult{}, publishOutOfTime(ctx, "the upload of blob "+upload.digest, false, nil)
			}
			return PublishResult{}, registryUnavailable(ctx, err)
		}
	}

	registerOperation := "the registration of discovery record " + discoveryDigest
	if ownTimeOver(ctx) {
		return PublishResult{}, publishOutOfTime(ctx, registerOperation, false, nil)
	}
	if err := s.arsClient.registerArtifact(ctx, arscontract.RegisterArtifactRequest{
		DiscoveryDigest:  discoveryDigest,
		DescriptorDigest: descriptorDigest,
	}); err != nil {
		if refused, ok := ownTimeOverAnswer(ctx, err); ok {
			return PublishResult{}, publishOutOfTime(ctx, registerOperation, true, refused)
		}
		if ownTimeOverRequest(ctx, err) {
			return PublishResult{}, publishOutOfTime(ctx, registerOperation, true, nil)
		}
		return PublishResult{}, registrationError(ctx, artifactDigest, err)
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

// RequestTooLarge is the publish error for a request longer than
// MaxRequestBytes, which AGS refuses before it decodes it.
func RequestTooLarge() *Error {
	return &Error{
		Status:  http.StatusRequestEntityTooLarge,
		Code:    codeRequestTooLarge,
		Message: fmt.Sprintf("the publish request is longer than the %d bytes AGS reads of one, which leave room for an artifact payload of at most %d bytes and %d bytes of artifact, publication and admission; publish a smaller payload or a shorter artifact type, output ID, runtime interface and policy decisions", MaxRequestBytes, arscontract.MaxBlobBytes, MaxMetadataBytes),
	}
}

// metadataTooLarge is the publish error for a request whose parts other
// than its payload are longer than MaxMetadataBytes, which AGS refuses
// before it decodes them.
func metadataTooLarge() *Error {
	return &Error{
		Status:  http.StatusRequestEntityTooLarge,
		Code:    codeRequestTooLarge,
		Message: fmt.Sprintf("the artifact, publication and admission of the publish request are longer than the %d bytes AGS reads of them; publish with a shorter artifact type, output ID, runtime interface and policy decisions", MaxMetadataBytes),
	}
}

// payloadTooLarge is the publish error for a payload of size bytes, longer
// than the artifact registry stores as one blob.
func payloadTooLarge(size int) *Error {
	return &Error{
		Status:  http.StatusRequestEntityTooLarge,
		Code:    codeRequestTooLarge,
		Message: fmt.Sprintf("the artifact payload is %d bytes, more than the %d bytes the artifact registry stores as one blob; publish a smaller payload", size, arscontract.MaxBlobBytes),
	}
}

// jsonBlobTooLarge is the publish error for a publish one of whose JSON
// blobs, which AGS builds from the request's metadata, is longer than
// arscontract.MaxJSONBlobBytes.
func jsonBlobTooLarge(upload blobUpload) *Error {
	return &Error{
		Status:  http.StatusRequestEntityTooLarge,
		Code:    codeRequestTooLarge,
		Message: fmt.Sprintf("the artifact %s AGS builds from this request is %d bytes, more than the %d bytes AGS publishes of it, the most ES reads of an artifact's evidence or discovery record; publish with a shorter artifact type, output ID, runtime interface and policy decisions", upload.name, len(upload.data), arscontract.MaxJSONBlobBytes),
	}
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
func registrationError(ctx context.Context, artifactDigest string, err error) *Error {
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
	return registryUnavailable(ctx, err)
}

// registryUnavailable is the publish error for an upload or a registration
// that failed for any other reason. Its message names the step and the
// registry's status, or says that the registry did not answer, and never
// carries the registry's answer or the transport error: those are details of
// AGS's dependency, not of the caller's request. For the operator, AGS logs
// one artifact_registry_failure event with the inbound request's trace ID:
// the step, and the registry's status with the error and digest of its JSON
// answer, or the transport error. It never logs the answer itself, as
// .docs/system_overview/observability.md requires of response bodies.
func registryUnavailable(ctx context.Context, err error) *Error {
	event := newRegistryFailureEvent(ctx)
	message := "AGS could not send its request to the artifact registry; publish again once the artifact registry is reachable"
	var refused *registryStatusError
	var unanswered *registryRequestError
	switch {
	case errors.As(err, &refused):
		event.Operation = refused.operation
		event.Status = refused.status
		event.AnswerBytes = &refused.bodyBytes
		event.AnswerTruncated = refused.truncated
		var answer arscontract.ArtifactErrorResponse
		if !refused.truncated && json.Unmarshal([]byte(refused.body), &answer) == nil {
			event.RegistryError = cutLogField(answer.Error)
			if isLabeledSHA256Digest(answer.Digest) {
				event.RegistryDigest = answer.Digest
			}
		}
		message = fmt.Sprintf("the artifact registry answered %d to %s; publish again once the artifact registry is healthy", refused.status, refused.operation)
	case errors.As(err, &unanswered):
		event.Operation = unanswered.operation
		event.Error = cutLogField(unanswered.err.Error())
		message = fmt.Sprintf("the artifact registry did not answer %s; publish again once the artifact registry is reachable", unanswered.operation)
	default:
		event.Error = cutLogField(err.Error())
	}
	logRegistryFailure(event)
	return &Error{Status: http.StatusServiceUnavailable, Code: codeDependencyError, Message: message}
}

// publishOutOfTime is the publish error for an artifact registry request that
// ended because AGS's own publish time was over. registrationSent separates
// a publish that sent no registration, and so registered nothing, from one
// whose registration AGS sent and whose outcome it no longer knows. answer,
// when AGS got one, keeps its status and the number of bytes read in the log.
func publishOutOfTime(ctx context.Context, operation string, registrationSent bool, answer *registryStatusError) *Error {
	message := publishOutOfTimeNotRegisteredMessage
	logged := "AGS ran out of time before this publish sent its registration, so this publish registered nothing"
	if registrationSent {
		message = publishOutOfTimeUnknownMessage
		logged = "AGS ran out of time while it waited for the answer to the registration"
	}
	event := newRegistryFailureEvent(ctx)
	event.Operation = operation
	event.Error = cutLogField(logged)
	if answer != nil {
		event.Status = answer.status
		bodyBytes := answer.bodyBytes
		event.AnswerBytes = &bodyBytes
	}
	logRegistryFailure(event)
	return &Error{Status: http.StatusServiceUnavailable, Code: codeDependencyError, Message: message}
}

// ownTimeOver reports whether ctx ended because its own time limit passed.
func ownTimeOver(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// ownTimeOverRequest reports whether err is a registry request that got no
// answer because ctx's own time limit passed.
func ownTimeOverRequest(ctx context.Context, err error) bool {
	var unanswered *registryRequestError
	return errors.As(err, &unanswered) && ownTimeOver(ctx)
}

// ownTimeOverAnswer reports whether err is a registry refusal whose body AGS
// could not read whole because its own publish time was over.
func ownTimeOverAnswer(ctx context.Context, err error) (*registryStatusError, bool) {
	var refused *registryStatusError
	if errors.As(err, &refused) && refused.readErr != nil && ownTimeOver(ctx) {
		return refused, true
	}
	return nil, false
}

func newRegistryFailureEvent(ctx context.Context) registryFailureEvent {
	event := registryFailureEvent{
		Event:      "artifact_registry_failure",
		Service:    builderServiceName,
		Dependency: "artifact-registry",
	}
	if trace, ok := observability.TraceContextFromContext(ctx); ok {
		event.TraceID = trace.TraceID
		event.RequestID = trace.RequestID
	}
	return event
}

func logRegistryFailure(event registryFailureEvent) {
	if line, err := json.Marshal(event); err == nil {
		log.Print(string(line))
	}
}

// maxLogFieldBytes bounds each free-text field of registryFailureEvent.
const maxLogFieldBytes = 512

func cutLogField(value string) string {
	if len(value) > maxLogFieldBytes {
		return value[:maxLogFieldBytes]
	}
	return value
}

// registryFailureEvent is the log line registryUnavailable writes. JSON
// encoding escapes any control character, so no field can start another log
// line. AnswerBytes is how much of the registry's answer AGS read, at most
// maxRegistryAnswerBytes, and AnswerTruncated says whether there was more.
type registryFailureEvent struct {
	Event           string `json:"event"`
	TraceID         string `json:"trace_id,omitempty"`
	RequestID       string `json:"request_id,omitempty"`
	Service         string `json:"service"`
	Dependency      string `json:"dependency"`
	Operation       string `json:"operation,omitempty"`
	Status          int    `json:"status,omitempty"`
	RegistryError   string `json:"registry_error,omitempty"`
	RegistryDigest  string `json:"registry_digest,omitempty"`
	AnswerBytes     *int   `json:"answer_bytes,omitempty"`
	AnswerTruncated bool   `json:"answer_truncated,omitempty"`
	Error           string `json:"error,omitempty"`
}

func (s *Service) buildArtifactEvidence(
	identity evidence.ArtifactIdentity,
	manifest Manifest,
	metadata DerivationMetadata,
	req PublishRequest,
	invoker InvokerInfo,
) (evidence.ArtifactEvidence, error) {
	record := evidence.ArtifactEvidence{
		Claims: evidence.Claims{
			SchemaVersion: evidence.Version,
			Package: evidence.PackageClaims{
				Identity: identity,
				Publication: evidence.Publication{
					BuilderService: builderServiceName,
					Invoker: evidence.Invoker{
						Service:   invoker.Service,
						Principal: invoker.Principal,
					},
					PolicyDecisions: toEvidencePolicyDecisions(normalizePolicyDecisions(req.Publication.PolicyDecisions)),
					BuildLogDigest:  req.Publication.BuildLogDigest,
				},
			},
			Admission: evidence.AdmissionClaims{
				Authorization: evidence.AuthorizationClaims{
					Derivation: evidence.DerivationAuthorization{
						DerivationSpecDigest: metadata.DerivationSpecDigest,
						OutputID:             metadata.OutputID,
					},
				},
				Execution: evidence.ExecutionClaims{
					Runtime: evidence.ExecutionRuntime{
						EnvironmentVariables: cloneStringsPreserveShape(manifest.RuntimeInterface.EnvironmentVariables),
						RequiredCapabilities: cloneStringsPreserveShape(manifest.RuntimeInterface.RequiredCapabilities),
						MountTargets:         cloneStringsPreserveShape(manifest.RuntimeInterface.MountTargets),
					},
					Workload: evidence.ExecutionWorkload{
						TargetPlatform: strings.TrimSpace(req.Admission.Workload.TargetPlatform),
					},
					Access: evidence.ExecutionAccess{
						NetworkAccess: req.Admission.Access.NetworkAccess,
					},
				},
			},
		},
	}

	canonical, err := record.CanonicalBytes()
	if err != nil {
		return evidence.ArtifactEvidence{}, err
	}
	signed, err := evidence.SignedBytes(canonical)
	if err != nil {
		return evidence.ArtifactEvidence{}, err
	}
	signature, err := s.signer.SignDetached(signed)
	if err != nil {
		return evidence.ArtifactEvidence{}, err
	}
	record.Seal = evidence.NewSeal(canonical, s.signer.KeyID(), s.signer.Algorithm(), signature)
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
	if len(req.Admission.Derivation.OutputID) > evidence.MaxOutputIDBytes {
		message := fmt.Sprintf(
			"admission.derivation.output_id is longer than %d bytes: publish the artifact with a shorter output_id",
			evidence.MaxOutputIDBytes,
		)
		return publishValidation{}, &Error{Status: http.StatusBadRequest, Code: codeInvalidRequest, Message: message}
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

// idleConnectionTimeout is how long AGS keeps a connection that no request
// uses, the same time as Go's default transport.
const idleConnectionTimeout = 90 * time.Second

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

	// The client's Timeout does not end a connection that is being made:
	// net/http goes on with it for a later request. The transport's two
	// limits do.
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	client := &http.Client{
		Timeout: timeout,
		Transport: observability.WrapRoundTripper(builderServiceName, "artifact-registry", true, &http.Transport{
			DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
			TLSHandshakeTimeout: timeout,
			IdleConnTimeout:     idleConnectionTimeout,
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{certificate},
				RootCAs:      rootCAs,
				ServerName:   cfg.ServerName,
			},
		}),
		// A redirect is the registry's answer, never an instruction: AGS
		// sends requests to the configured address only.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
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
	// One byte past the bound tells a longer answer, which is not healthy
	// whatever it starts with; so is anything after the one JSON document.
	body, err := io.ReadAll(io.LimitReader(response.Body, maxRegistryAnswerBytes+1))
	if err != nil || len(body) > maxRegistryAnswerBytes {
		return false
	}
	var payload dependencyHealthResponse
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&payload); err != nil {
		return false
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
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

	operation := "the upload of blob " + digest
	response, err := c.client.Do(request)
	if err != nil {
		return &registryRequestError{operation: operation, err: err}
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		return newRegistryStatusError(operation, response)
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

	operation := "the registration of discovery record " + requestBody.DiscoveryDigest
	response, err := c.client.Do(request)
	if err != nil {
		return &registryRequestError{operation: operation, err: err}
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		return newRegistryStatusError(operation, response)
	}
	return nil
}

// registryStatusError is an artifact registry answer with an unexpected
// HTTP status, as opposed to a request that never got an answer. body is the
// answer's body as AGS read it, without surrounding white space: at most
// maxRegistryAnswerBytes, which bodyBytes counts, and truncated says whether
// the answer was longer. readErr is the error that ended a shorter read, if
// any.
type registryStatusError struct {
	operation string
	status    int
	body      string
	bodyBytes int
	truncated bool
	readErr   error
}

// newRegistryStatusError reads at most maxRegistryAnswerBytes of the
// answer's body. A read that fails keeps what it read before the failure and
// the error; an answer longer than the bound is cut and is not a read error.
func newRegistryStatusError(operation string, response *http.Response) *registryStatusError {
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxRegistryAnswerBytes+1))
	truncated := len(body) > maxRegistryAnswerBytes
	if truncated {
		body = body[:maxRegistryAnswerBytes]
		readErr = nil
	}
	return &registryStatusError{
		operation: operation,
		status:    response.StatusCode,
		body:      strings.TrimSpace(string(body)),
		bodyBytes: len(body),
		truncated: truncated,
		readErr:   readErr,
	}
}

// registryRequestError is a request to the artifact registry that got no
// answer: it could not be sent, or the connection failed or timed out.
type registryRequestError struct {
	operation string
	err       error
}

func (e *registryRequestError) Error() string {
	return e.operation + ": " + e.err.Error()
}

func (e *registryRequestError) Unwrap() error {
	return e.err
}

// alreadyRegistered reports whether the registry answered that its index
// already holds artifactDigest with other digests: status 409 and a body
// whose error is arscontract.ArtifactAlreadyRegisteredError and whose
// artifact digest is artifactDigest. AGS reads no field of a body it cut.
func (e *registryStatusError) alreadyRegistered(artifactDigest string) bool {
	if e.status != http.StatusConflict || e.truncated {
		return false
	}
	var answer arscontract.ArtifactErrorResponse
	if err := json.Unmarshal([]byte(e.body), &answer); err != nil {
		return false
	}
	return answer.Error == arscontract.ArtifactAlreadyRegisteredError && answer.ArtifactDigest == artifactDigest
}

func (e *registryStatusError) Error() string {
	return fmt.Sprintf("%s: the artifact registry answered %d: %q", e.operation, e.status, e.body)
}

func (c *dependencyClient) get(ctx context.Context, path string) (*http.Response, error) {
	requestURL := c.baseURL.ResolveReference(&url.URL{Path: path})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return nil, err
	}
	return c.client.Do(request)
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

func toEvidencePolicyDecisions(decisions []PolicyDecision) []evidence.PolicyDecision {
	normalized := make([]evidence.PolicyDecision, 0, len(decisions))
	for _, decision := range decisions {
		normalized = append(normalized, evidence.PolicyDecision{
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
	return labeledSHA256DigestPattern.MatchString(value)
}
