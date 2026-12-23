package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"execution-substrate/es/admission"
)

// waitingLifecycleService holds each Prepare and Submit until its context ends.
type waitingLifecycleService struct {
	fakeLifecycleService
	started chan struct{}
	ended   chan error
}

func (s waitingLifecycleService) wait(ctx context.Context) *admission.Error {
	close(s.started)
	select {
	case <-ctx.Done():
		s.ended <- ctx.Err()
	case <-time.After(30 * time.Second):
		s.ended <- nil
	}
	return &admission.Error{Status: http.StatusServiceUnavailable, Code: "submission_failed", Message: "ended"}
}

func (s waitingLifecycleService) Prepare(ctx context.Context, _ admission.PrepareRequest) (admission.PrepareResult, *admission.Error) {
	return admission.PrepareResult{}, s.wait(ctx)
}

func (s waitingLifecycleService) Submit(ctx context.Context, _ admission.PrepareRequest) (admission.SubmitResult, *admission.Error) {
	return admission.SubmitResult{}, s.wait(ctx)
}

// The admission service stops its work when its context ends, so the context
// it gets must end when the caller closes the connection.
func TestCallerWhoLeavesEndsTheContextOfItsPrepareAndSubmit(t *testing.T) {
	for _, route := range []string{"/v1/executions:prepare", "/v1/executions:submit"} {
		t.Run(route, func(t *testing.T) {
			service := waitingLifecycleService{started: make(chan struct{}), ended: make(chan error, 1)}
			handler := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true }).Handler()
			caller := authorizedLifecycleRequest(http.MethodPost, route).Context()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// The caller's identity comes from the fixture's connection. All
				// else, the end of the context included, is this connection's.
				handler.ServeHTTP(w, r.WithContext(connectionContext{Context: r.Context(), caller: caller}))
			}))
			defer server.Close()

			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			body := `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:` + strings.Repeat("a", 64) +
				`","derivation_spec_digest":"sha256:` + strings.Repeat("b", 64) + `","output_id":"runtime"},"mode":"async"}`
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+route, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Content-Type", "application/json")
			answered := make(chan string, 1)
			go func() {
				response, err := server.Client().Do(request)
				if err != nil {
					answered <- err.Error()
					return
				}
				defer func() { _ = response.Body.Close() }()
				text, _ := io.ReadAll(response.Body)
				answered <- response.Status + " " + string(text)
			}()
			select {
			case <-service.started:
			case answer := <-answered:
				t.Fatalf("the request did not reach the service: %s", answer)
			case <-time.After(30 * time.Second):
				t.Fatal("the request did not reach the service within 30 s")
			}
			leave()
			if err := <-service.ended; err != context.Canceled {
				t.Fatalf("the service's context after the caller left: %v, want %v", err, context.Canceled)
			}
		})
	}
}

// connectionContext is a request's own context with the values of caller.
type connectionContext struct {
	context.Context
	caller context.Context
}

func (c connectionContext) Value(key any) any {
	if value := c.caller.Value(key); value != nil {
		return value
	}
	return c.Context.Value(key)
}
