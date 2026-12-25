package publish

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"execution-substrate/ags/sign"
)

// timeLimitedRegistryTransport answers uploads and registration without
// looking at the request's context, and holds the fifth upload until the
// context ends before answering it.
type timeLimitedRegistryTransport struct {
	uploads       int
	registerCalls int
	holdUpload    int
	failHeld      bool
	uploadDigests []string
}

func (t *timeLimitedRegistryTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	switch {
	case request.Method == http.MethodPut && strings.HasPrefix(request.URL.Path, "/v1/blobs/"):
		t.uploads++
		t.uploadDigests = append(t.uploadDigests, strings.TrimPrefix(request.URL.Path, "/v1/blobs/"))
		if t.uploads == t.holdUpload {
			<-request.Context().Done()
			if t.failHeld {
				return nil, request.Context().Err()
			}
		}
		return &http.Response{
			StatusCode:    http.StatusCreated,
			Body:          io.NopCloser(strings.NewReader("")),
			ContentLength: 0,
			Header:        http.Header{},
			Request:       request,
		}, nil
	case request.Method == http.MethodPost && request.URL.Path == "/v1/artifacts:register":
		t.registerCalls++
		return &http.Response{
			StatusCode:    http.StatusCreated,
			Body:          io.NopCloser(strings.NewReader("")),
			ContentLength: 0,
			Header:        http.Header{},
			Request:       request,
		}, nil
	default:
		return nil, &registryRequestError{operation: "unexpected request", err: io.ErrUnexpectedEOF}
	}
}

// byteWithError returns one byte together with its error on its first read.
type byteWithError struct{ err error }

func (r byteWithError) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = ' '
	return 1, r.err
}

// A refusal longer than the bound is cut and logged as truncated even when
// the read that reached the bound also failed: it is not a read error.
func TestARefusalLongerThanTheBoundIsNotAReadError(t *testing.T) {
	body := io.MultiReader(
		strings.NewReader(strings.Repeat(" ", maxRegistryAnswerBytes)),
		byteWithError{err: io.ErrUnexpectedEOF},
	)
	answer := newRegistryStatusError("the upload of blob sha256:00", &http.Response{
		StatusCode: http.StatusInternalServerError,
		Body:       io.NopCloser(body),
	})
	if !answer.truncated || answer.bodyBytes != maxRegistryAnswerBytes || answer.readErr != nil {
		t.Fatalf("longer refusal = %q, truncated %v, %d bytes, read error %v", answer.body, answer.truncated, answer.bodyBytes, answer.readErr)
	}
}

func timeLimitedPublishService(t *testing.T, transport http.RoundTripper) *Service {
	return timeLimitedPublishServiceWithTimeout(t, transport, time.Minute)
}

func timeLimitedPublishServiceWithTimeout(t *testing.T, transport http.RoundTripper, timeout time.Duration) *Service {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sign.NewEd25519Signer("ags-test-signer", hex.EncodeToString(privateKey), hex.EncodeToString(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	return &Service{
		arsClient: &dependencyClient{
			baseURL: mustParseURL(t, "https://registry.invalid"),
			client:  &http.Client{Timeout: timeout, Transport: transport},
		},
		signer: signer,
	}
}

func registryTestResponse(request *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode:    status,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Request:       request,
	}
}

// When AGS's own time is over before the first upload, Publish sends no
// upload and no registration and answers that this publish registered nothing.
func TestPublishOutOfTimeBeforeUploadsSendsNothingToTheRegistry(t *testing.T) {
	buffer := captureLog(t)
	transport := &timeLimitedRegistryTransport{}
	service := timeLimitedPublishService(t, transport)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	result, publishErr := service.Publish(ctx, operatorTestCaller(), validPublishRequest())
	if result != (PublishResult{}) || publishErr == nil ||
		publishErr.Status != http.StatusServiceUnavailable ||
		publishErr.Code != codeDependencyError ||
		publishErr.Message != publishOutOfTimeNotRegisteredMessage {
		t.Fatalf("Publish = %+v, %+v, want 503 %s %q", result, publishErr, codeDependencyError, publishOutOfTimeNotRegisteredMessage)
	}
	if transport.uploads != 0 || transport.registerCalls != 0 {
		t.Fatalf("registry received %d uploads and %d registrations, want none", transport.uploads, transport.registerCalls)
	}
	events := registryFailureEvents(t, buffer)
	if len(events) != 1 {
		t.Fatalf("logged %d artifact_registry_failure events, want 1", len(events))
	}
	operation, _ := events[0]["operation"].(string)
	logged, _ := events[0]["error"].(string)
	if !strings.HasPrefix(operation, "the upload of blob sha256:") ||
		!strings.Contains(logged, "AGS ran out of time") ||
		!strings.Contains(logged, "before this publish sent its registration") ||
		!strings.Contains(logged, "this publish registered nothing") {
		t.Fatalf("logged %v, want the upload step and AGS's own time over before this publish sent its registration", events[0])
	}
}

// When AGS's own time ends during an upload, the log event names the upload of
// that blob by its digest and says that this publish registered nothing.
func TestPublishOutOfTimeDuringUploadLogsThatUpload(t *testing.T) {
	buffer := captureLog(t)
	transport := &timeLimitedRegistryTransport{holdUpload: 3, failHeld: true}
	service := timeLimitedPublishService(t, transport)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	result, publishErr := service.Publish(ctx, operatorTestCaller(), validPublishRequest())
	if result != (PublishResult{}) || publishErr == nil ||
		publishErr.Status != http.StatusServiceUnavailable ||
		publishErr.Code != codeDependencyError ||
		publishErr.Message != publishOutOfTimeNotRegisteredMessage {
		t.Fatalf("Publish = %+v, %+v, want 503 %s %q", result, publishErr, codeDependencyError, publishOutOfTimeNotRegisteredMessage)
	}
	if transport.uploads != 3 || transport.registerCalls != 0 || len(transport.uploadDigests) != 3 {
		t.Fatalf(
			"registry received %d uploads of %v and %d registrations, want three uploads and no registration",
			transport.uploads,
			transport.uploadDigests,
			transport.registerCalls,
		)
	}
	wantOperation := "the upload of blob " + transport.uploadDigests[2]
	if !strings.HasPrefix(wantOperation, "the upload of blob sha256:") {
		t.Fatalf("the held upload digest %q is not a labeled sha256 digest", transport.uploadDigests[2])
	}
	events := registryFailureEvents(t, buffer)
	if len(events) != 1 {
		t.Fatalf("logged %d artifact_registry_failure events, want 1", len(events))
	}
	operation, _ := events[0]["operation"].(string)
	logged, _ := events[0]["error"].(string)
	if operation != wantOperation ||
		!strings.Contains(logged, "AGS ran out of time") ||
		!strings.Contains(logged, "before this publish sent its registration") ||
		!strings.Contains(logged, "this publish registered nothing") ||
		strings.Contains(logged, "artifact is not registered") {
		t.Fatalf("logged %v, want operation %q, AGS's own time over, and no claim that the artifact is not registered", events[0], wantOperation)
	}
}

// When AGS's own time is over after the five uploads and before the
// registration is sent, Publish sends no registration and answers the
// message that this publish registered nothing.
func TestPublishOutOfTimeBeforeRegistrationSendsNoRegistration(t *testing.T) {
	buffer := captureLog(t)
	transport := &timeLimitedRegistryTransport{holdUpload: 5}
	service := timeLimitedPublishService(t, transport)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	result, publishErr := service.Publish(ctx, operatorTestCaller(), validPublishRequest())
	if result != (PublishResult{}) || publishErr == nil ||
		publishErr.Status != http.StatusServiceUnavailable ||
		publishErr.Code != codeDependencyError ||
		publishErr.Message != publishOutOfTimeNotRegisteredMessage {
		t.Fatalf("Publish = %+v, %+v, want 503 %s %q", result, publishErr, codeDependencyError, publishOutOfTimeNotRegisteredMessage)
	}
	if transport.uploads != 5 || transport.registerCalls != 0 {
		t.Fatalf("registry received %d uploads and %d registrations, want five uploads and no registration", transport.uploads, transport.registerCalls)
	}
	events := registryFailureEvents(t, buffer)
	if len(events) != 1 {
		t.Fatalf("logged %d artifact_registry_failure events, want 1", len(events))
	}
	operation, _ := events[0]["operation"].(string)
	logged, _ := events[0]["error"].(string)
	if !strings.HasPrefix(operation, "the registration of discovery record ") ||
		!strings.Contains(logged, "AGS ran out of time") ||
		!strings.Contains(logged, "before this publish sent its registration") ||
		!strings.Contains(logged, "this publish registered nothing") {
		t.Fatalf("logged %v, want the registration step and AGS's own time over before it was sent", events[0])
	}
}

// A registry answer that arrived when AGS's own time ended is passed on as
// that answer means today, not replaced by a timeout message.
func TestPublishPassesOnARegistryAnswerWhenItsOwnTimeEnds(t *testing.T) {
	baseline, baselineErr := publishCaptured(t, operatorTestCaller(), validPublishRequest(), nil, http.StatusCreated, http.StatusCreated)
	if baselineErr != nil {
		t.Fatalf("baseline publish: %+v", baselineErr)
	}

	t.Run("an upload answer", func(t *testing.T) {
		buffer := captureLog(t)
		answerBody := `{"error":"late registry refusal","digest":"` + baseline.result.PayloadDigest + `"}`
		transport := &lateRegistryAnswerTransport{
			answerUpload: 1,
			status:       http.StatusInternalServerError,
			body:         answerBody,
		}
		service := timeLimitedPublishService(t, transport)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result, publishErr := service.Publish(ctx, operatorTestCaller(), validPublishRequest())
		wantMessage := fmt.Sprintf(
			"the artifact registry answered 500 to the upload of blob %s; publish again once the artifact registry is healthy",
			baseline.result.PayloadDigest,
		)
		if result != (PublishResult{}) || publishErr == nil ||
			publishErr.Status != http.StatusServiceUnavailable ||
			publishErr.Code != codeDependencyError ||
			publishErr.Message != wantMessage {
			t.Fatalf("Publish = %+v, %+v, want 503 %s %q", result, publishErr, codeDependencyError, wantMessage)
		}
		if ctx.Err() != context.DeadlineExceeded || transport.uploads != 1 || transport.registerCalls != 0 {
			t.Fatalf("ctx error %v, uploads %d, register calls %d", ctx.Err(), transport.uploads, transport.registerCalls)
		}
		events := registryFailureEvents(t, buffer)
		if len(events) != 1 {
			t.Fatalf("logged %d artifact_registry_failure events, want 1", len(events))
		}
		event := events[0]
		operation, _ := event["operation"].(string)
		if operation != "the upload of blob "+baseline.result.PayloadDigest ||
			event["status"] != float64(http.StatusInternalServerError) ||
			event["registry_error"] != "late registry refusal" ||
			event["registry_digest"] != baseline.result.PayloadDigest ||
			event["error"] != nil {
			t.Fatalf("logged %v, want the registry's upload refusal, not AGS's own timeout", event)
		}
	})

	t.Run("the registration answer", func(t *testing.T) {
		buffer := captureLog(t)
		transport := &lateRegistryAnswerTransport{
			answerRegistration: true,
			status:             http.StatusConflict,
			body:               alreadyRegisteredAnswer(baseline.result.ArtifactDigest),
		}
		service := timeLimitedPublishService(t, transport)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		result, publishErr := service.Publish(ctx, operatorTestCaller(), validPublishRequest())
		if result != (PublishResult{}) || publishErr == nil ||
			publishErr.Status != http.StatusConflict ||
			publishErr.Code != codeArtifactConflict ||
			!strings.Contains(publishErr.Message, baseline.result.ArtifactDigest) ||
			!strings.Contains(publishErr.Message, "already registered with different evidence or manifest") {
			t.Fatalf("Publish = %+v, %+v, want 409 %s naming the artifact", result, publishErr, codeArtifactConflict)
		}
		if ctx.Err() != context.DeadlineExceeded || transport.uploads != 5 || transport.registerCalls != 1 {
			t.Fatalf("ctx error %v, uploads %d, register calls %d", ctx.Err(), transport.uploads, transport.registerCalls)
		}
		if events := registryFailureEvents(t, buffer); len(events) != 0 {
			t.Fatalf("logged %d artifact_registry_failure events for the registry's conflict, want none: %q", len(events), buffer.String())
		}
	})
}

type lateRegistryAnswerTransport struct {
	answerUpload       int
	answerRegistration bool
	status             int
	body               string
	uploads            int
	registerCalls      int
}

func (t *lateRegistryAnswerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	switch {
	case request.Method == http.MethodPut && strings.HasPrefix(request.URL.Path, "/v1/blobs/"):
		t.uploads++
		if t.uploads == t.answerUpload {
			<-request.Context().Done()
			return registryTestResponse(request, t.status, t.body), nil
		}
		return registryTestResponse(request, http.StatusCreated, ""), nil
	case request.Method == http.MethodPost && request.URL.Path == "/v1/artifacts:register":
		t.registerCalls++
		if t.answerRegistration {
			<-request.Context().Done()
			return registryTestResponse(request, t.status, t.body), nil
		}
		return registryTestResponse(request, http.StatusCreated, ""), nil
	default:
		return nil, io.ErrUnexpectedEOF
	}
}

// The registry client's own timeout_seconds is not AGS's own publish time:
// its message and log line stay the dependency failure they were before the
// publish time limit existed.
func TestPublishKeepsTheRegistryClientTimeoutAnswerAndLog(t *testing.T) {
	t.Run("an upload times out", func(t *testing.T) {
		buffer := captureLog(t)
		transport := &clientTimeoutTransport{failUpload: 1}
		service := timeLimitedPublishServiceWithTimeout(t, transport, 200*time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		result, publishErr := service.Publish(ctx, operatorTestCaller(), validPublishRequest())
		if transport.uploadDigest == "" {
			t.Fatal("the transport saw no upload digest")
		}
		operation := "the upload of blob " + transport.uploadDigest
		wantMessage := "the artifact registry did not answer " + operation + "; publish again once the artifact registry is reachable"
		if result != (PublishResult{}) || publishErr == nil ||
			publishErr.Status != http.StatusServiceUnavailable ||
			publishErr.Code != codeDependencyError ||
			publishErr.Message != wantMessage {
			t.Fatalf("Publish = %+v, %+v, want 503 %s %q", result, publishErr, codeDependencyError, wantMessage)
		}
		if ctx.Err() != nil || transport.uploads != 1 || transport.registerCalls != 0 {
			t.Fatalf("ctx error %v, uploads %d, register calls %d", ctx.Err(), transport.uploads, transport.registerCalls)
		}
		wantError := "Put \"https://registry.invalid/v1/blobs/" + transport.uploadDigest +
			"\": context deadline exceeded"
		requireRegistryClientTimeoutLog(t, buffer, operation, wantError)
	})

	t.Run("the registration times out", func(t *testing.T) {
		buffer := captureLog(t)
		transport := &clientTimeoutTransport{failRegistration: true}
		service := timeLimitedPublishServiceWithTimeout(t, transport, 200*time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		result, publishErr := service.Publish(ctx, operatorTestCaller(), validPublishRequest())
		if transport.discoveryDigest == "" {
			t.Fatal("the transport saw no discovery digest")
		}
		operation := "the registration of discovery record " + transport.discoveryDigest
		wantMessage := "the artifact registry did not answer " + operation + "; publish again once the artifact registry is reachable"
		if result != (PublishResult{}) || publishErr == nil ||
			publishErr.Status != http.StatusServiceUnavailable ||
			publishErr.Code != codeDependencyError ||
			publishErr.Message != wantMessage {
			t.Fatalf("Publish = %+v, %+v, want 503 %s %q", result, publishErr, codeDependencyError, wantMessage)
		}
		if ctx.Err() != nil || transport.uploads != 5 || transport.registerCalls != 1 {
			t.Fatalf("ctx error %v, uploads %d, register calls %d", ctx.Err(), transport.uploads, transport.registerCalls)
		}
		wantError := "Post \"https://registry.invalid/v1/artifacts:register\": context deadline exceeded"
		requireRegistryClientTimeoutLog(t, buffer, operation, wantError)
	})
}

func requireRegistryClientTimeoutLog(t *testing.T, buffer *bytes.Buffer, operation string, wantError string) {
	t.Helper()
	events := registryFailureEvents(t, buffer)
	if len(events) != 1 {
		t.Fatalf("logged %d artifact_registry_failure events, want 1: %q", len(events), buffer.String())
	}
	event := events[0]
	logged, _ := event["error"].(string)
	withClientTimeout := wantError + " (Client.Timeout exceeded while awaiting headers)"
	if event["operation"] != operation || (logged != wantError && logged != withClientTimeout) ||
		event["status"] != nil || event["answer_bytes"] != nil || event["registry_error"] != nil ||
		strings.Contains(logged, "AGS ran out of time") {
		t.Fatalf("logged %v, want operation %q and error %q or %q", event, operation, wantError, withClientTimeout)
	}
}

type clientTimeoutTransport struct {
	failUpload       int
	failRegistration bool
	uploads          int
	registerCalls    int
	uploadDigest     string
	discoveryDigest  string
}

func (t *clientTimeoutTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	switch {
	case request.Method == http.MethodPut && strings.HasPrefix(request.URL.Path, "/v1/blobs/"):
		t.uploads++
		if t.uploads == t.failUpload {
			t.uploadDigest = strings.TrimPrefix(request.URL.Path, "/v1/blobs/")
			<-request.Context().Done()
			return nil, request.Context().Err()
		}
		return registryTestResponse(request, http.StatusCreated, ""), nil
	case request.Method == http.MethodPost && request.URL.Path == "/v1/artifacts:register":
		t.registerCalls++
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		var stream struct {
			DiscoveryDigest string `json:"discovery_digest"`
		}
		if err := json.Unmarshal(body, &stream); err != nil {
			return nil, err
		}
		t.discoveryDigest = stream.DiscoveryDigest
		if t.failRegistration {
			<-request.Context().Done()
			return nil, request.Context().Err()
		}
		return registryTestResponse(request, http.StatusCreated, ""), nil
	default:
		return nil, io.ErrUnexpectedEOF
	}
}

// A caller that leaves is not AGS's own time running out: the publish keeps
// the dependency failure it has today and sends no registration.
func TestPublishWhenTheCallerLeavesKeepsTheDependencyFailure(t *testing.T) {
	buffer := captureLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	transport := &callerLeavingTransport{cancel: cancel}
	service := timeLimitedPublishService(t, transport)
	result, publishErr := service.Publish(ctx, operatorTestCaller(), validPublishRequest())
	if result != (PublishResult{}) || publishErr == nil ||
		publishErr.Status != http.StatusServiceUnavailable ||
		publishErr.Code != codeDependencyError ||
		!strings.HasPrefix(publishErr.Message, "the artifact registry did not answer the upload of blob ") ||
		!strings.HasSuffix(publishErr.Message, "; publish again once the artifact registry is reachable") {
		t.Fatalf("Publish = %+v, %+v, want the dependency failure of a caller that left", result, publishErr)
	}
	if transport.uploads != 1 || transport.registerCalls != 0 {
		t.Fatalf("registry received %d uploads and %d registrations, want one upload and no registration", transport.uploads, transport.registerCalls)
	}
	events := registryFailureEvents(t, buffer)
	if len(events) != 1 {
		t.Fatalf("logged %d artifact_registry_failure events, want 1", len(events))
	}
	logged, _ := events[0]["error"].(string)
	if !strings.Contains(logged, context.Canceled.Error()) {
		t.Fatalf("logged %v, want the transport error context canceled", events[0])
	}
}

// callerLeavingTransport cancels the publish's context after the first upload
// and, like net/http's transport, answers no request whose context has ended.
type callerLeavingTransport struct {
	cancel        context.CancelFunc
	uploads       int
	registerCalls int
}

func (t *callerLeavingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	switch {
	case request.Method == http.MethodPut && strings.HasPrefix(request.URL.Path, "/v1/blobs/"):
		t.uploads++
		if t.uploads == 1 {
			t.cancel()
		}
		return &http.Response{
			StatusCode:    http.StatusCreated,
			Body:          io.NopCloser(strings.NewReader("")),
			ContentLength: 0,
			Header:        http.Header{},
			Request:       request,
		}, nil
	case request.Method == http.MethodPost && request.URL.Path == "/v1/artifacts:register":
		t.registerCalls++
		return &http.Response{
			StatusCode:    http.StatusCreated,
			Body:          io.NopCloser(strings.NewReader("")),
			ContentLength: 0,
			Header:        http.Header{},
			Request:       request,
		}, nil
	default:
		return nil, io.ErrUnexpectedEOF
	}
}
