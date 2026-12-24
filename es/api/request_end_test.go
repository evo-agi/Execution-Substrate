package api

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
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
	return &admission.Error{Status: http.StatusInternalServerError, Code: "submission_failed", Message: "ended"}
}

func (s waitingLifecycleService) Prepare(ctx context.Context, _ admission.PrepareRequest) (admission.PrepareResult, *admission.Error) {
	return admission.PrepareResult{}, s.wait(ctx)
}

func (s waitingLifecycleService) Submit(ctx context.Context, _ admission.PrepareRequest) (admission.SubmitResult, *admission.Error) {
	return admission.SubmitResult{}, s.wait(ctx)
}

var runRequestBody = `{"schema_version":"v1","invocation":{"schema_version":"v1","artifact_digest":"sha256:` + strings.Repeat("a", 64) +
	`","derivation_spec_digest":"sha256:` + strings.Repeat("b", 64) + `","output_id":"runtime"},"mode":"async"}`

// serveOverHTTP serves service's API over plain HTTP connections, with the
// given write timeout. The caller's identity comes from a fixture's
// connection. All else, the end of a context included, is the real
// connection's.
func serveOverHTTP(t *testing.T, service preparationService, writeTimeout time.Duration) *httptest.Server {
	t.Helper()
	handler := NewServer(service, "bootstrap", []string{"operator/local"}, func() bool { return true }).Handler()
	caller := authorizedLifecycleRequest(http.MethodPost, "/").Context()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(connectionContext{Context: r.Context(), caller: caller}))
	}))
	server.Config.WriteTimeout = writeTimeout
	server.Start()
	t.Cleanup(server.Close)
	return server
}

// The admission service stops its work when its context ends, so the context
// it gets must end when the caller closes the connection.
func TestCallerWhoLeavesEndsTheContextOfItsPrepareAndSubmit(t *testing.T) {
	for _, route := range []string{"/v1/executions:prepare", "/v1/executions:submit"} {
		t.Run(route, func(t *testing.T) {
			service := waitingLifecycleService{started: make(chan struct{}), ended: make(chan error, 1)}
			server := serveOverHTTP(t, service, 0)
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+route, strings.NewReader(runRequestBody))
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

// A Submit ends at four fifths of the server's write timeout, counted from its
// headers and not from its body, so that its caller still gets the answer. A
// Prepare starts nothing and has no such end.
func TestSubmitEndsAtFourFifthsOfTheWriteTimeout(t *testing.T) {
	for _, test := range []struct {
		name         string
		route        string
		writeTimeout time.Duration
		bodyAfter    time.Duration
		want         time.Duration
	}{
		{name: "write 1 s", route: "submit", writeTimeout: time.Second, want: 800 * time.Millisecond},
		{name: "write 2 s", route: "submit", writeTimeout: 2 * time.Second, want: 1600 * time.Millisecond},
		{name: "write 2 s, body 1 s after the headers", route: "submit", writeTimeout: 2 * time.Second, bodyAfter: time.Second, want: 1600 * time.Millisecond},
		{name: "no write timeout", route: "submit"},
		{name: "prepare", route: "prepare", writeTimeout: time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			service := waitingLifecycleService{started: make(chan struct{}), ended: make(chan error, 1)}
			server := serveOverHTTP(t, service, test.writeTimeout)
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			sent := time.Now()
			if _, err := fmt.Fprintf(conn, "POST /v1/executions:%s HTTP/1.1\r\nHost: es\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", test.route, len(runRequestBody)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(test.bodyAfter)
			if _, err := io.WriteString(conn, runRequestBody); err != nil {
				t.Fatal(err)
			}
			<-service.started
			if test.want == 0 {
				select {
				case err := <-service.ended:
					t.Fatalf("the context ended with %v after %v", err, time.Since(sent))
				case <-time.After(1500 * time.Millisecond):
				}
				return
			}
			if err := <-service.ended; err != context.DeadlineExceeded {
				t.Fatalf("the context ended with %v, want %v", err, context.DeadlineExceeded)
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("the caller got no answer: %v", err)
			}
			_ = response.Body.Close()
			// A deadline never fires early; 300 ms covers a loaded runner.
			if took := time.Since(sent); response.StatusCode != http.StatusInternalServerError || took < test.want || took > test.want+300*time.Millisecond {
				t.Fatalf("answer %d after %v, want 500 after %v", response.StatusCode, took, test.want)
			}
		})
	}
}
