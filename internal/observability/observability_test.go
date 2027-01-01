package observability

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInvalidTraceparentGeneratesNewTraceAndPropagates(t *testing.T) {
	capture := startObservabilityLogCapture(t)

	var downstreamTraceParent string
	downstream := httptest.NewServer(WrapHandler("downstream", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamTraceParent = r.Header.Get(TraceParentHeader)
		w.WriteHeader(http.StatusNoContent)
	})))
	defer downstream.Close()

	outboundClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: WrapRoundTripper("upstream", "downstream", true, downstream.Client().Transport),
	}

	upstream := httptest.NewServer(WrapHandler("upstream", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, downstream.URL+"/dep", nil)
		if err != nil {
			t.Fatalf("new outbound request: %v", err)
		}

		response, err := outboundClient.Do(request)
		if err != nil {
			t.Fatalf("outbound request failed: %v", err)
		}
		defer response.Body.Close()
		w.WriteHeader(http.StatusNoContent)
	})))
	defer upstream.Close()

	capture.Reset()

	request, err := http.NewRequest(http.MethodGet, upstream.URL+"/entry", nil)
	if err != nil {
		t.Fatalf("new inbound request: %v", err)
	}
	request.Header.Set(TraceParentHeader, "not-a-traceparent")

	response, err := upstream.Client().Do(request)
	if err != nil {
		t.Fatalf("do inbound request: %v", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", response.StatusCode)
	}

	propagatedTraceID, ok := traceIDFromTraceParent(downstreamTraceParent)
	if !ok {
		t.Fatalf("expected valid propagated traceparent, got %q", downstreamTraceParent)
	}

	events := capture.Events(t)
	upstreamInbound := requireObservedEvent(t, events, "inbound_request_complete", "upstream", "", "GET /entry")
	upstreamOutbound := requireObservedEvent(t, events, "outbound_dependency_complete", "upstream", "downstream", "GET /dep")
	downstreamInbound := requireObservedEvent(t, events, "inbound_request_complete", "downstream", "", "GET /dep")

	for _, event := range []observedEvent{upstreamInbound, upstreamOutbound, downstreamInbound} {
		if event.TraceID != propagatedTraceID {
			t.Fatalf("expected propagated trace id %q, got %+v", propagatedTraceID, event)
		}
	}
}

func TestInboundFailureClassification(t *testing.T) {
	testCases := []struct {
		name           string
		statusCode     int
		expectedStatus string
	}{
		{name: "client error", statusCode: http.StatusNotFound, expectedStatus: "client_error"},
		{name: "server error", statusCode: http.StatusInternalServerError, expectedStatus: "server_error"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			capture := startObservabilityLogCapture(t)

			handler := WrapHandler("svc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if capture.BufferLen() != 0 {
					t.Fatalf("expected no logs before handler completion, got %q", capture.RawString())
				}
				http.Error(w, http.StatusText(testCase.statusCode), testCase.statusCode)
			}))

			server := httptest.NewServer(handler)
			defer server.Close()

			capture.Reset()

			response, err := server.Client().Get(server.URL + "/test")
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			defer response.Body.Close()
			_, _ = io.ReadAll(response.Body)

			events := capture.Events(t)
			if len(events) != 1 {
				t.Fatalf("expected exactly one inbound completion log, got %d: %+v", len(events), events)
			}
			if events[0].Event != "inbound_request_complete" {
				t.Fatalf("unexpected event: %+v", events[0])
			}
			if events[0].Status != testCase.expectedStatus {
				t.Fatalf("expected status %q, got %+v", testCase.expectedStatus, events[0])
			}
		})
	}
}

func TestInboundCompletionLogsStatusSentToClient(t *testing.T) {
	testCases := []struct {
		name                string
		respond             func(http.ResponseWriter) error
		wantClientStatus    int
		wantBody            string
		readBody            bool
		wantWriteHeaderWarn bool
	}{
		{
			name: "first of two WriteHeader calls counts",
			respond: func(w http.ResponseWriter) error {
				w.WriteHeader(http.StatusCreated)
				w.WriteHeader(http.StatusInternalServerError)
				return nil
			},
			wantClientStatus:    http.StatusCreated,
			readBody:            true,
			wantWriteHeaderWarn: true,
		},
		{
			name: "Write before WriteHeader counts as 200",
			respond: func(w http.ResponseWriter) error {
				_, err := w.Write([]byte("written first"))
				w.WriteHeader(http.StatusInternalServerError)
				return err
			},
			wantClientStatus:    http.StatusOK,
			wantBody:            "written first",
			readBody:            true,
			wantWriteHeaderWarn: true,
		},
		{
			name: "103 then 200 logs the final 200",
			respond: func(w http.ResponseWriter) error {
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusOK)
				return nil
			},
			wantClientStatus: http.StatusOK,
			readBody:         true,
		},
		{
			name: "100 then 200 logs the final 200",
			respond: func(w http.ResponseWriter) error {
				w.WriteHeader(http.StatusContinue)
				w.WriteHeader(http.StatusOK)
				return nil
			},
			wantClientStatus: http.StatusOK,
			readBody:         true,
		},
		{
			name: "199 then 200 logs the final 200",
			respond: func(w http.ResponseWriter) error {
				w.WriteHeader(199)
				w.WriteHeader(http.StatusOK)
				return nil
			},
			wantClientStatus: http.StatusOK,
			readBody:         true,
		},
		{
			name: "101 counts as the final status",
			respond: func(w http.ResponseWriter) error {
				w.WriteHeader(http.StatusSwitchingProtocols)
				return nil
			},
			wantClientStatus: http.StatusSwitchingProtocols,
		},
		{
			name: "no WriteHeader or Write call counts as 200",
			respond: func(http.ResponseWriter) error {
				return nil
			},
			wantClientStatus: http.StatusOK,
			readBody:         true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			capture := startObservabilityLogCapture(t)
			handlerErrors := make(chan error, 1)
			handler := WrapHandler("svc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handlerErrors <- testCase.respond(w)
			}))
			server := httptest.NewServer(handler)
			defer server.Close()
			capture.Reset()

			client := server.Client()
			client.Timeout = 60 * time.Second
			response, err := client.Get(server.URL + "/status")
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			var body []byte
			if testCase.readBody {
				body, err = io.ReadAll(response.Body)
			}
			response.Body.Close()
			if err != nil {
				t.Fatalf("read response body: %v", err)
			}
			if err := <-handlerErrors; err != nil {
				t.Fatalf("handler response error: %v", err)
			}

			if response.StatusCode != testCase.wantClientStatus {
				t.Fatalf("client status = %d, want %d", response.StatusCode, testCase.wantClientStatus)
			}
			if string(body) != testCase.wantBody {
				t.Fatalf("response body = %q, want %q", string(body), testCase.wantBody)
			}

			events := capture.Events(t)
			if len(events) != 1 {
				t.Fatalf("expected one inbound completion log, got %d: %+v", len(events), events)
			}
			event := events[0]
			wantLogStatus := classifyInboundStatus(response.StatusCode)
			if event.Event != "inbound_request_complete" || event.Status != wantLogStatus {
				t.Fatalf("event = %+v, want inbound_request_complete with status %q", event, wantLogStatus)
			}
			gotWarning := strings.Contains(capture.RawString(), "superfluous response.WriteHeader call")
			if gotWarning != testCase.wantWriteHeaderWarn {
				t.Fatalf("superfluous WriteHeader warning = %v, want %v; log output: %q", gotWarning, testCase.wantWriteHeaderWarn, capture.RawString())
			}
		})
	}
}

func TestOutboundFailureClassification(t *testing.T) {
	testCases := []struct {
		name           string
		roundTripper   http.RoundTripper
		expectedErr    error
		expectedStatus string
	}{
		{
			name:           "timeout",
			roundTripper:   staticRoundTripper{err: timeoutError{}},
			expectedErr:    timeoutError{},
			expectedStatus: "timeout",
		},
		{
			name:           "dependency failure",
			roundTripper:   staticRoundTripper{err: errTransportFailure},
			expectedErr:    errTransportFailure,
			expectedStatus: "dependency_failure",
		},
		{
			name:           "matched context deadline",
			roundTripper:   staticRoundTripper{err: deadlineMatchedError{}},
			expectedErr:    deadlineMatchedError{},
			expectedStatus: "timeout",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			capture := startObservabilityLogCapture(t)
			client := &http.Client{
				Transport: WrapRoundTripper("svc", "dep", true, testCase.roundTripper),
			}

			request, err := http.NewRequestWithContext(WithTraceContext(context.Background(), TraceContext{
				TraceID:   "0123456789abcdef0123456789abcdef",
				RequestID: "1111111111111111",
			}), http.MethodGet, "https://dependency.internal/path", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}

			capture.Reset()
			_, err = client.Do(request)
			if !errors.Is(err, testCase.expectedErr) {
				t.Fatalf("client.Do error = %v, want %v", err, testCase.expectedErr)
			}

			events := capture.Events(t)
			if len(events) != 1 {
				t.Fatalf("expected one dependency log, got %d: %+v", len(events), events)
			}
			event := events[0]
			if event.Event != "outbound_dependency_complete" {
				t.Fatalf("unexpected event: %+v", event)
			}
			if event.Status != testCase.expectedStatus {
				t.Fatalf("expected status %q, got %+v", testCase.expectedStatus, event)
			}
		})
	}
}

func TestTraceContextFromContextRequiresBothIDs(t *testing.T) {
	full := TraceContext{
		TraceID:   "4bf92f3577b34da6a3ce929d0e0e4736",
		RequestID: "1111111111111111",
	}
	if got, ok := TraceContextFromContext(WithTraceContext(context.Background(), full)); !ok || got != full {
		t.Fatalf("complete trace context: got %+v, %v", got, ok)
	}
	for i, ctx := range []context.Context{
		context.Background(),
		WithTraceContext(context.Background(), TraceContext{RequestID: full.RequestID}),
		WithTraceContext(context.Background(), TraceContext{TraceID: full.TraceID}),
		WithTraceContext(context.Background(), TraceContext{}),
		context.WithValue(context.Background(), traceContextKey, "not a trace context"),
	} {
		if got, ok := TraceContextFromContext(ctx); ok || got != (TraceContext{}) {
			t.Fatalf("incomplete trace context %d: got %+v, %v", i, got, ok)
		}
	}
}

func TestValidTraceparentContinuesTraceWithNewRequestID(t *testing.T) {
	capture := startObservabilityLogCapture(t)
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentID = "00f067aa0ba902b7"
	var contexts []TraceContext
	handler := WrapHandler("svc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trace, ok := TraceContextFromContext(r.Context())
		if !ok {
			t.Error("handler context has no trace context")
		}
		contexts = append(contexts, trace)
		w.WriteHeader(http.StatusNoContent)
	}))
	for range 2 {
		request := httptest.NewRequest(http.MethodGet, "/entry", nil)
		request.Header.Set("traceparent", "00-"+traceID+"-"+parentID+"-01")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("expected status %d, got %d", http.StatusNoContent, recorder.Code)
		}
	}
	events := capture.Events(t)
	if len(events) != 2 {
		t.Fatalf("expected two inbound completion logs, got %d: %+v", len(events), events)
	}
	seen := map[string]bool{}
	for i, event := range events {
		if event.Event != "inbound_request_complete" || event.TraceID != traceID || event.Service != "svc" || event.Route != "GET /entry" || event.Status != "success" {
			t.Fatalf("unexpected inbound event: %+v", event)
		}
		if event.RequestID == "" || event.RequestID == traceID || event.RequestID == parentID || seen[event.RequestID] {
			t.Fatalf("request %d has a non-local or repeated request_id: %+v", i, event)
		}
		seen[event.RequestID] = true
		if _, err := time.ParseDuration(event.Duration); err != nil {
			t.Fatalf("request %d has invalid duration %q: %v", i, event.Duration, err)
		}
		if contexts[i].TraceID != traceID || contexts[i].RequestID != event.RequestID {
			t.Fatalf("request %d handler context %+v does not match event %+v", i, contexts[i], event)
		}
	}
}

func TestInvalidTraceparentStartsANewTracePerRequest(t *testing.T) {
	capture := startObservabilityLogCapture(t)
	const rejectedTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentID = "00f067aa0ba902b7"
	handler := WrapHandler("svc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	headers := []string{
		"not-a-traceparent",
		"01-" + rejectedTraceID + "-" + parentID + "-01",
		"",
		"00-" + strings.Repeat("0", 32) + "-" + parentID + "-01",
		"00-" + rejectedTraceID + "-" + strings.Repeat("0", 16) + "-01",
		"00-4Bf92f3577b34da6a3ce929d0e0e4736-" + parentID + "-01",
		"00-" + rejectedTraceID + "-00F067aa0ba902b7-01",
		"00-" + rejectedTraceID + "-" + parentID + "-0A",
	}
	for _, header := range headers {
		request := httptest.NewRequest(http.MethodGet, "/entry", nil)
		if header != "" {
			request.Header.Set("traceparent", header)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("header %q: response status = %d, want %d", header, recorder.Code, http.StatusNoContent)
		}
	}
	events := capture.Events(t)
	if len(events) != len(headers) {
		t.Fatalf("expected %d inbound completion logs, got %d: %+v", len(headers), len(events), events)
	}
	seenTrace := map[string]bool{}
	seenRequest := map[string]bool{}
	rejectedTraceIDs := map[string]bool{
		rejectedTraceID:                    true,
		"4Bf92f3577b34da6a3ce929d0e0e4736": true,
		strings.Repeat("0", 32):            true,
	}
	for i, event := range events {
		if event.TraceID == "" || rejectedTraceIDs[event.TraceID] || seenTrace[event.TraceID] {
			t.Fatalf("request %d did not start a fresh trace: %+v", i, event)
		}
		if event.RequestID == "" || event.RequestID == event.TraceID || seenRequest[event.RequestID] {
			t.Fatalf("request %d did not get a fresh local request_id: %+v", i, event)
		}
		seenTrace[event.TraceID] = true
		seenRequest[event.RequestID] = true
	}
}

func TestInboundWithoutExplicitStatusLogsSuccessWithEscapedPath(t *testing.T) {
	capture := startObservabilityLogCapture(t)
	handler := WrapHandler("svc", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	request := httptest.NewRequest(http.MethodGet, "/a%2Fb", nil)
	handler.ServeHTTP(httptest.NewRecorder(), request)
	events := capture.Events(t)
	if len(events) != 1 || events[0].Status != "success" || events[0].Route != "GET /a%2Fb" {
		t.Fatalf("unexpected inbound completion event: %+v", events)
	}
}

func TestRouteLabelNormalizesMethodAndPath(t *testing.T) {
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/entry", "GET /entry"},
		{"GET", "", "GET /"},
		{"", "/entry", "/entry"},
		{"", "", "/"},
		{" POST ", " /entry ", "POST /entry"},
		{"GET", "/" + strings.Repeat("a", MaxLogTextBytes), "GET /" + strings.Repeat("a", MaxLogTextBytes-5) + "..."},
		{"", "/" + strings.Repeat("a", MaxLogTextBytes), "/" + strings.Repeat("a", MaxLogTextBytes-1) + "..."},
	} {
		if got := routeLabel(tc.method, tc.path); got != tc.want {
			t.Fatalf("routeLabel(%q, %q) = %q, want %q", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestTraceIDFromTraceParentValidatesFormat(t *testing.T) {
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentID = "00f067aa0ba902b7"
	valid := "00-" + traceID + "-" + parentID + "-01"
	for _, tc := range []struct {
		name, value, want string
		ok                bool
	}{
		{"valid", valid, traceID, true},
		{"surrounded by whitespace", " \t" + valid + " \n", traceID, true},
		{"all-zero flags", "00-" + traceID + "-" + parentID + "-00", traceID, true},
		{"empty", "", "", false},
		{"too few parts", "00-" + traceID + "-" + parentID, "", false},
		{"too many parts", valid + "-00", "", false},
		{"other version", "01-" + traceID + "-" + parentID + "-01", "", false},
		{"non-hex trace id", "00-" + strings.Repeat("g", 32) + "-" + parentID + "-01", "", false},
		{"all-zero trace id", "00-" + strings.Repeat("0", 32) + "-" + parentID + "-01", "", false},
		{"all-zero parent id", "00-" + traceID + "-" + strings.Repeat("0", 16) + "-01", "", false},
		{"upper-case trace id digit", "00-4Bf92f3577b34da6a3ce929d0e0e4736-" + parentID + "-01", "", false},
		{"upper-case parent id digit", "00-" + traceID + "-00F067aa0ba902b7-01", "", false},
		{"upper-case flags digit", "00-" + traceID + "-" + parentID + "-0A", "", false},
		{"short trace id", "00-" + strings.Repeat("a", 30) + "-" + parentID + "-01", "", false},
		{"long trace id", "00-" + strings.Repeat("a", 34) + "-" + parentID + "-01", "", false},
		{"non-hex parent id", "00-" + traceID + "-" + strings.Repeat("g", 16) + "-01", "", false},
		{"short parent id", "00-" + traceID + "-" + strings.Repeat("b", 14) + "-01", "", false},
		{"long parent id", "00-" + traceID + "-" + strings.Repeat("b", 18) + "-01", "", false},
		{"non-hex flags", "00-" + traceID + "-" + parentID + "-gg", "", false},
		{"empty flags", "00-" + traceID + "-" + parentID + "-", "", false},
		{"long flags", "00-" + traceID + "-" + parentID + "-0000", "", false},
	} {
		got, ok := traceIDFromTraceParent(tc.value)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("%s: traceIDFromTraceParent(%q) = %q, %v; want %q, %v", tc.name, tc.value, got, ok, tc.want, tc.ok)
		}
	}
}

func TestInboundStatusClassificationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{199, "server_error"},
		{200, "success"},
		{399, "success"},
		{400, "client_error"},
		{499, "client_error"},
		{500, "server_error"},
	} {
		if got := classifyInboundStatus(tc.status); got != tc.want {
			t.Fatalf("classifyInboundStatus(%d) = %q, want %q", tc.status, got, tc.want)
		}
	}
}

func TestOutboundResponseStatusClassification(t *testing.T) {
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const requestID = "1111111111111111"
	for _, tc := range []struct {
		status int
		want   string
	}{
		{http.StatusNoContent, "success"},
		{http.StatusBadRequest, "client_error"},
		{http.StatusServiceUnavailable, "server_error"},
	} {
		capture := startObservabilityLogCapture(t)
		transport := WrapRoundTripper("svc", "dep", false, staticRoundTripper{response: &http.Response{
			StatusCode: tc.status,
			Header:     make(http.Header),
			Body:       http.NoBody,
		}})
		request, err := http.NewRequestWithContext(WithTraceContext(context.Background(), TraceContext{TraceID: traceID, RequestID: requestID}), http.MethodGet, "https://dependency.internal/path", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := transport.RoundTrip(request)
		if err != nil {
			t.Fatalf("status %d: %v", tc.status, err)
		}
		response.Body.Close()
		events := capture.Events(t)
		if len(events) != 1 || events[0].Status != tc.want {
			t.Fatalf("status %d: got events %+v, want status %q", tc.status, events, tc.want)
		}
	}
}

func TestOutboundPropagationUsesOutboundRequestIDAndLeavesRequestUnchanged(t *testing.T) {
	capture := startObservabilityLogCapture(t)
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const inboundRequestID = "1111111111111111"
	const callerTraceParent = "00-0123456789abcdef0123456789abcdef-fedcba9876543210-01"
	const contentType = "application/json"
	recording := &recordingRoundTripper{statusCode: http.StatusNoContent}
	transport := WrapRoundTripper("svc", "dep", true, recording)
	ctx := WithTraceContext(context.Background(), TraceContext{TraceID: traceID, RequestID: inboundRequestID})
	requests := make([]*http.Request, 2)
	for i := range requests {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://dependency.internal/path", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("traceparent", callerTraceParent)
		request.Header.Set("Content-Type", contentType)
		response, err := transport.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		requests[i] = request
	}
	events := capture.Events(t)
	if len(events) != 2 {
		t.Fatalf("expected two dependency logs, got %d: %+v", len(events), events)
	}
	seen := map[string]bool{}
	for i, event := range events {
		if event.Event != "outbound_dependency_complete" || event.TraceID != traceID || event.Service != "svc" || event.Dependency != "dep" || event.Route != "GET /path" || event.Status != "success" {
			t.Fatalf("unexpected dependency event: %+v", event)
		}
		if event.RequestID == "" || event.RequestID == inboundRequestID || event.RequestID == traceID || seen[event.RequestID] {
			t.Fatalf("call %d has a non-local or repeated request_id: %+v", i, event)
		}
		seen[event.RequestID] = true
		if _, err := time.ParseDuration(event.Duration); err != nil {
			t.Fatalf("call %d has invalid duration %q: %v", i, event.Duration, err)
		}
		if got := requests[i].Header.Values("traceparent"); len(got) != 1 || got[0] != callerTraceParent {
			t.Fatalf("call %d caller request traceparent = %q, want [%q]", i, got, callerTraceParent)
		}
		wantTraceParent := "00-" + traceID + "-" + event.RequestID + "-01"
		if got := recording.headers[i].Values("traceparent"); len(got) != 1 || got[0] != wantTraceParent {
			t.Fatalf("call %d sent traceparent = %q, want [%q]", i, got, wantTraceParent)
		}
		if got := recording.headers[i].Get("Content-Type"); got != contentType {
			t.Fatalf("call %d sent Content-Type %q, want %q", i, got, contentType)
		}
	}
}

func TestOutboundPropagationDisabledLeavesTraceparentAbsent(t *testing.T) {
	capture := startObservabilityLogCapture(t)
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const inboundRequestID = "1111111111111111"
	recording := &recordingRoundTripper{statusCode: http.StatusOK}
	transport := WrapRoundTripper("svc", "dep", false, recording)
	ctx := WithTraceContext(context.Background(), TraceContext{TraceID: traceID, RequestID: inboundRequestID})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://dependency.internal/path", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if got := request.Header.Get("traceparent"); got != "" {
		t.Fatalf("caller request gained traceparent %q", got)
	}
	if got := recording.headers[0].Get("traceparent"); got != "" {
		t.Fatalf("disabled propagation sent traceparent %q", got)
	}
	events := capture.Events(t)
	if len(events) != 1 || events[0].TraceID != traceID || events[0].RequestID == "" || events[0].RequestID == inboundRequestID {
		t.Fatalf("unexpected dependency event: %+v", events)
	}
}

func TestOutboundWithoutTraceContextStartsNewTraceAndRequestID(t *testing.T) {
	capture := startObservabilityLogCapture(t)
	recording := &recordingRoundTripper{statusCode: http.StatusNoContent}
	transport := WrapRoundTripper("svc", "dep", true, recording)
	request, err := http.NewRequest(http.MethodGet, "https://dependency.internal/path", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	events := capture.Events(t)
	if len(events) != 1 {
		t.Fatalf("expected one dependency log, got %d: %+v", len(events), events)
	}
	event := events[0]
	if event.TraceID == "" || event.RequestID == "" {
		t.Fatalf("missing generated identifiers: %+v", event)
	}
	if got, want := recording.headers[0].Get("traceparent"), "00-"+event.TraceID+"-"+event.RequestID+"-01"; got != want {
		t.Fatalf("sent traceparent %q, want %q", got, want)
	}
	if got := request.Header.Get("traceparent"); got != "" {
		t.Fatalf("caller request gained traceparent %q", got)
	}
}

// A handler sets the time limits of its own connection, also behind the wrapper.
func TestWrapHandlerLetsAHandlerSetTheTimeLimitsOfItsConnection(t *testing.T) {
	server := httptest.NewUnstartedServer(WrapHandler("svc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil {
			t.Errorf("SetWriteDeadline: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	})))
	server.Config.WriteTimeout = 100 * time.Millisecond
	server.Start()
	defer server.Close()
	response, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatalf("the answer was cut off: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Errorf("status %d, want 204", response.StatusCode)
	}
}

func TestWrapRoundTripperUsesGivenTransportAndDefaultsToDefaultTransport(t *testing.T) {
	base := &staticRoundTripper{}
	wrapper := WrapRoundTripper("svc", "dep", false, base)
	unwrapper, ok := wrapper.(interface{ Unwrap() http.RoundTripper })
	if !ok || unwrapper.Unwrap() != base {
		t.Fatalf("WrapRoundTripper did not keep the given transport: %v", wrapper)
	}
	defaultWrapper := WrapRoundTripper("svc", "dep", false, nil)
	unwrapper, ok = defaultWrapper.(interface{ Unwrap() http.RoundTripper })
	if !ok || unwrapper.Unwrap() != http.DefaultTransport {
		t.Fatalf("WrapRoundTripper did not default to http.DefaultTransport: %v", defaultWrapper)
	}
}

type observabilityLogCapture struct {
	buffer   bytes.Buffer
	previous io.Writer
	flags    int
}

type observedEvent struct {
	Event      string `json:"event"`
	TraceID    string `json:"trace_id"`
	RequestID  string `json:"request_id"`
	Service    string `json:"service"`
	Route      string `json:"route"`
	Dependency string `json:"dependency,omitempty"`
	Status     string `json:"status"`
	Duration   string `json:"duration"`
}

type staticRoundTripper struct {
	response *http.Response
	err      error
}

var errTransportFailure = net.UnknownNetworkError("transport failure")

func (s staticRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return s.response, s.err
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type deadlineMatchedError struct{}

func (deadlineMatchedError) Error() string        { return "deadline exceeded" }
func (deadlineMatchedError) Is(target error) bool { return target == context.DeadlineExceeded }

type recordingRoundTripper struct {
	statusCode int
	headers    []http.Header
}

func (r *recordingRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	r.headers = append(r.headers, request.Header.Clone())
	return &http.Response{StatusCode: r.statusCode, Header: make(http.Header), Body: http.NoBody}, nil
}

func startObservabilityLogCapture(t *testing.T) *observabilityLogCapture {
	t.Helper()

	capture := &observabilityLogCapture{
		previous: log.Writer(),
		flags:    log.Flags(),
	}
	log.SetFlags(0)
	log.SetOutput(&capture.buffer)
	t.Cleanup(func() {
		log.SetOutput(capture.previous)
		log.SetFlags(capture.flags)
	})
	return capture
}

func (c *observabilityLogCapture) Reset() {
	c.buffer.Reset()
}

func (c *observabilityLogCapture) BufferLen() int {
	return c.buffer.Len()
}

func (c *observabilityLogCapture) RawString() string {
	return c.buffer.String()
}

func (c *observabilityLogCapture) Events(t *testing.T) []observedEvent {
	t.Helper()

	time.Sleep(25 * time.Millisecond)

	var events []observedEvent
	scanner := bufio.NewScanner(bytes.NewReader(c.buffer.Bytes()))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var event observedEvent
		if err := json.Unmarshal([]byte(line), &event); err == nil && event.Event != "" {
			events = append(events, event)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan log output: %v", err)
	}
	return events
}

func requireObservedEvent(t *testing.T, events []observedEvent, eventName string, service string, dependency string, route string) observedEvent {
	t.Helper()

	for _, event := range events {
		if event.Event == eventName && event.Service == service && event.Dependency == dependency && event.Route == route {
			return event
		}
	}
	t.Fatalf("missing event %q service=%q dependency=%q route=%q in %+v", eventName, service, dependency, route, events)
	return observedEvent{}
}

var _ net.Error = timeoutError{}
var _ http.RoundTripper = staticRoundTripper{}
