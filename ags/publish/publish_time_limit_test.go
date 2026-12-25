package publish

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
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
}

func (t *timeLimitedRegistryTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	switch {
	case request.Method == http.MethodPut && strings.HasPrefix(request.URL.Path, "/v1/blobs/"):
		t.uploads++
		if t.uploads == t.holdUpload {
			<-request.Context().Done()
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

func timeLimitedPublishService(t *testing.T, transport http.RoundTripper) *Service {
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
			client:  &http.Client{Timeout: time.Minute, Transport: transport},
		},
		signer: signer,
	}
}

// When AGS's own time is over before the first upload, Publish sends no
// upload and no registration and answers the not-registered message.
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
	logged, _ := events[0]["error"].(string)
	if !strings.Contains(logged, "AGS ran out of time") {
		t.Fatalf("logged %v, want AGS's own time over", events[0])
	}
}

// When AGS's own time is over after the five uploads and before the
// registration is sent, Publish sends no registration and answers the
// not-registered message.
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
	if !strings.HasPrefix(operation, "the registration of discovery record ") || !strings.Contains(logged, "AGS ran out of time") {
		t.Fatalf("logged %v, want the registration step and AGS's own time over", events[0])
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
