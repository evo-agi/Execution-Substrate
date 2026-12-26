package app_test

// What AGS does when its own publish time ends: it begins no further upload
// or registration, answers 503 artifact_registry_unavailable with a complete
// JSON body, and logs why. The stand-in registry delays or withholds answers
// under ARS's certificate, and the real ARS of the tests shows that publishing
// the same request again is safe.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	agsapp "execution-substrate/ags/app"
	agsconfig "execution-substrate/ags/config"
)

const (
	publishOutOfTimeNotRegisteredMessage = "AGS ran out of time before this publish sent its registration, so this publish registered nothing: " +
		"publish the same request again"
	publishOutOfTimeUnknownMessage = "AGS ran out of time while it waited for the answer to the registration, so it does not know " +
		"whether the artifact is registered: publish the same request again"
)

// startAGSWithTimeouts starts AGS in this process with separate HTTP read and
// write timeouts and artifact registry client timeout, in seconds.
func startAGSWithTimeouts(t *testing.T, fixture *tlsFixture, registryAddr string, readSeconds, writeSeconds, dependencySeconds int) *agsapp.App {
	t.Helper()
	service, err := agsapp.New(agsconfig.Config{
		HTTP: agsconfig.HTTPConfig{
			BindAddress:            "127.0.0.1",
			Port:                   0,
			ReadTimeoutSeconds:     readSeconds,
			WriteTimeoutSeconds:    writeSeconds,
			ShutdownTimeoutSeconds: 5,
		},
		TLS:           agsconfig.TLSConfig{CertFile: fixture.agsServerCertPath, KeyFile: fixture.agsServerKeyPath, ClientCAFile: fixture.clientCAPath},
		Security:      agsconfig.SecurityConfig{BootstrapIssuerCommonName: fixture.bootstrapCACN},
		Authorization: agsconfig.AuthorizationConfig{AllowedSPIFFEPathPrefixes: []string{operatorCallerPath}},
		Dependencies: agsconfig.DependenciesConfig{ArtifactRegistry: agsconfig.DependencyConfig{
			BaseURL: "https://" + registryAddr, ServerName: fixture.arsServerName,
			ClientCertFile: fixture.agsClientCertPath, ClientKeyFile: fixture.agsClientKeyPath, RootCAFile: fixture.runtimeCAPath, TimeoutSeconds: dependencySeconds,
		}},
		Signer: agsconfig.SignerConfig{Algorithm: "ed25519", KeyID: fixture.agsKeyID, PrivateKeyHex: fixture.agsPrivateKeyHex, PublicKeyHex: fixture.agsPublicKeyHex},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := service.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = service.Shutdown(ctx)
	})
	return service
}

type recordedRegistryRequests struct {
	mu      sync.Mutex
	targets []string
}

func (r *recordedRegistryRequests) record(request *http.Request) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.targets = append(r.targets, request.Method+" "+request.URL.Path)
	return len(r.targets)
}

func (r *recordedRegistryRequests) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.targets...)
}

func artifactRegistryFailureEventsFromLog(t *testing.T, text string) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(text, "\n") {
		start := strings.Index(line, "{")
		if start < 0 {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(line[start:]), &event); err != nil {
			t.Fatalf("log line %q is not one JSON event: %v", line, err)
		}
		if event["event"] == "artifact_registry_failure" {
			events = append(events, event)
		}
	}
	return events
}

// publishAnswer returns the answer's head before the blank line and the whole
// body after it, read to its end.
func publishAnswer(t *testing.T, fixture *tlsFixture, agsAddr string, body []byte) (string, string) {
	t.Helper()
	raw := publishRaw(t, fixture, agsAddr, body)
	head, answer, ok := strings.Cut(raw, "\r\n\r\n")
	if !ok {
		t.Fatalf("AGS answer has no end of headers: %q", raw)
	}
	return head, answer
}

func statusLine(head string) string {
	return strings.SplitN(head, "\r\n", 2)[0]
}

func wantErrorBody(t *testing.T, message string) string {
	t.Helper()
	encoded, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return `{"success":false,"error":` + string(encoded) + `,"code":"artifact_registry_unavailable"}` + "\n"
}

func requireOutOfTimeLog(t *testing.T, logText string, operationPrefix string, loggedPart string) {
	t.Helper()
	events := artifactRegistryFailureEventsFromLog(t, logText)
	if len(events) != 1 {
		t.Fatalf("logged %d artifact_registry_failure events, want 1: %q", len(events), logText)
	}
	event := events[0]
	operation, _ := event["operation"].(string)
	logged, _ := event["error"].(string)
	if event["service"] != "artifact-governance" || event["dependency"] != "artifact-registry" ||
		!strings.HasPrefix(operation, operationPrefix) || !strings.Contains(logged, "AGS ran out of time") ||
		!strings.Contains(logged, loggedPart) {
		t.Fatalf("logged %v, want service, dependency, operation %q, AGS's own time over and %q", event, operationPrefix, loggedPart)
	}
	if trace, _ := event["trace_id"].(string); trace == "" {
		t.Fatalf("logged %v, want the inbound request's trace_id", event)
	}
	if requestID, _ := event["request_id"].(string); requestID == "" {
		t.Fatalf("logged %v, want the inbound request's request_id", event)
	}
}

// A publish whose body is still arriving when the write timeout is over gets
// no answer and sends nothing to ARS; one whose body is still arriving when
// the read timeout is over, before the write timeout, gets 400 invalid_request
// and sends nothing to ARS.
func TestAGSPublishSlowRequestBodyAtReadAndWriteTimeouts(t *testing.T) {
	fixture := newTLSFixture(t)

	t.Run("the write timeout is over first", func(t *testing.T) {
		registry := startScriptedRegistry(t, fixture)
		requests := &recordedRegistryRequests{}
		registry.set(func(request *http.Request, conn net.Conn) {
			requests.record(request)
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		ags := startAGSWithTimeouts(t, fixture, registry.addr, 2, 1, 1)
		raw, readErr := publishSlowBody(t, fixture, ags.Addr(), publishBodyWithType(t, "slow-body-past-write-timeout"))
		if raw != "" {
			t.Fatalf("publish with a slow body answered %q, want no answer", raw)
		}
		if readErr != nil {
			var netErr net.Error
			if errors.As(readErr, &netErr) && netErr.Timeout() {
				t.Fatalf("waiting for AGS to close the connection timed out: %v", readErr)
			}
		}
		if targets := requests.snapshot(); len(targets) != 0 {
			t.Fatalf("registry received %v, want no request", targets)
		}
	})

	t.Run("the read timeout is over before the write timeout", func(t *testing.T) {
		registry := startScriptedRegistry(t, fixture)
		requests := &recordedRegistryRequests{}
		registry.set(func(request *http.Request, conn net.Conn) {
			requests.record(request)
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		ags := startAGSWithTimeouts(t, fixture, registry.addr, 1, 2, 1)
		raw, readErr := publishSlowBody(t, fixture, ags.Addr(), publishBodyWithType(t, "slow-body-past-read-timeout"))
		if readErr != nil {
			t.Fatalf("read publish answer: %v (got %q)", readErr, raw)
		}
		head, answer, ok := strings.Cut(raw, "\r\n\r\n")
		if !ok {
			t.Fatalf("AGS answer has no end of headers: %q", raw)
		}
		if statusLine(head) != "HTTP/1.1 400 Bad Request" {
			t.Fatalf("publish answer head %q body %q, want 400", head, answer)
		}
		const wantBody = `{"success":false,"error":"invalid request body","code":"invalid_request"}` + "\n"
		if answer != wantBody {
			t.Fatalf("publish answer body %q, want %q", answer, wantBody)
		}
		if targets := requests.snapshot(); len(targets) != 0 {
			t.Fatalf("registry received %v, want no request", targets)
		}
	})
}

// publishSlowBody sends the headers and half of body over TLS and reads until
// AGS answers or closes the connection.
func publishSlowBody(t *testing.T, fixture *tlsFixture, agsAddr string, body []byte) (string, error) {
	t.Helper()
	conn, err := tls.Dial("tcp", agsAddr, fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	header := fmt.Sprintf(
		"POST /v1/artifacts:publish HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		agsAddr,
		len(body),
	)
	if _, err := io.WriteString(conn, header); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(body[:len(body)/2]); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(60 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, readErr := io.ReadAll(conn)
	return string(raw), readErr
}

// Each of the five uploads, and then the registration, is the slow request:
// the publish ends at four fifths of the write timeout with a complete 503
// answer and no later request reaches the registry.
func TestAGSPublishEndsWithACompleteAnswerAtFourFifthsOfTheWriteTimeout(t *testing.T) {
	fixture := newTLSFixture(t)

	for slowUpload := 1; slowUpload <= 5; slowUpload++ {
		slowUpload := slowUpload
		t.Run(fmt.Sprintf("upload %d is the slow one", slowUpload), func(t *testing.T) {
			t.Parallel()
			registry := startScriptedRegistry(t, fixture)
			requests := &recordedRegistryRequests{}
			registry.set(func(request *http.Request, conn net.Conn) {
				index := requests.record(request)
				if index == slowUpload {
					return
				}
				writeRaw(conn, rawAnswer("201 Created", "", ""))
			})
			ags := startAGSWithTimeLimit(t, fixture, registry.addr, 2)
			body := publishBodyWithType(t, fmt.Sprintf("slow-upload-%d", slowUpload))
			head, answer := publishAnswer(t, fixture, ags.Addr(), body)
			if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
				t.Fatalf("publish answer head %q body %q, want 503", head, answer)
			}
			if want := wantErrorBody(t, publishOutOfTimeNotRegisteredMessage); answer != want {
				t.Fatalf("publish answer body %q, want %q", answer, want)
			}
			targets := requests.snapshot()
			if len(targets) != slowUpload {
				t.Fatalf("registry received %d requests %v, want only the %d uploads up to the slow one", len(targets), targets, slowUpload)
			}
			for _, target := range targets {
				if !strings.HasPrefix(target, http.MethodPut+" /v1/blobs/") {
					t.Fatalf("registry received %q, want only uploads before the registration", target)
				}
			}
		})
	}

	t.Run("the registration is the slow one", func(t *testing.T) {
		t.Parallel()
		registry := startScriptedRegistry(t, fixture)
		requests := &recordedRegistryRequests{}
		registry.set(func(request *http.Request, conn net.Conn) {
			requests.record(request)
			if request.Method == http.MethodPost {
				return
			}
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		ags := startAGSWithTimeLimit(t, fixture, registry.addr, 2)
		head, answer := publishAnswer(t, fixture, ags.Addr(), publishBodyWithType(t, "slow-registration"))
		if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
			t.Fatalf("publish answer head %q, want 503", head)
		}
		if want := wantErrorBody(t, publishOutOfTimeUnknownMessage); answer != want {
			t.Fatalf("publish answer body %q, want %q", answer, want)
		}
		targets := requests.snapshot()
		if len(targets) != 6 {
			t.Fatalf("registry received %d requests %v, want five uploads and the registration", len(targets), targets)
		}
		for index, target := range targets {
			if index < 5 && !strings.HasPrefix(target, http.MethodPut+" /v1/blobs/") {
				t.Fatalf("registry request %d is %q, want an upload", index+1, target)
			}
		}
		if targets[5] != http.MethodPost+" /v1/artifacts:register" {
			t.Fatalf("registry request 6 is %q, want the registration", targets[5])
		}
	})

	t.Run("all six requests are a little slow and only their sum is too long", func(t *testing.T) {
		t.Parallel()
		registry := startScriptedRegistry(t, fixture)
		requests := &recordedRegistryRequests{}
		registry.set(func(request *http.Request, conn net.Conn) {
			index := requests.record(request)
			switch {
			case index <= 5:
				time.Sleep(1100 * time.Millisecond)
			case index == 6:
				time.Sleep(1800 * time.Millisecond)
			}
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		ags := startAGSWithTimeLimit(t, fixture, registry.addr, 8)
		head, answer := publishAnswer(t, fixture, ags.Addr(), publishBodyWithType(t, "slow-sum"))
		if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
			t.Fatalf("publish answer head %q, want 503", head)
		}
		if want := wantErrorBody(t, publishOutOfTimeUnknownMessage); answer != want {
			t.Fatalf("publish answer body %q, want %q", answer, want)
		}
		targets := requests.snapshot()
		if len(targets) != 6 {
			t.Fatalf("registry received %d requests %v, want all six requests", len(targets), targets)
		}
		if targets[5] != http.MethodPost+" /v1/artifacts:register" {
			t.Fatalf("registry request 6 is %q, want the registration", targets[5])
		}
	})

	t.Run("a publish that ends in time succeeds", func(t *testing.T) {
		t.Parallel()
		registry := startScriptedRegistry(t, fixture)
		requests := &recordedRegistryRequests{}
		registry.set(func(request *http.Request, conn net.Conn) {
			requests.record(request)
			time.Sleep(50 * time.Millisecond)
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		ags := startAGSWithTimeLimit(t, fixture, registry.addr, 2)
		head, answer := publishAnswer(t, fixture, ags.Addr(), publishBodyWithType(t, "in-time"))
		if statusLine(head) != "HTTP/1.1 200 OK" {
			t.Fatalf("publish answer head %q body %q, want 200", head, answer)
		}
		var result publishResponse
		if err := json.Unmarshal([]byte(answer), &result); err != nil {
			t.Fatalf("publish answer %q: %v", answer, err)
		}
		if !result.Published || result.ArtifactDigest == "" || result.DiscoveryDigest == "" || result.DescriptorDigest == "" ||
			result.EvidenceDigest == "" || result.ManifestDigest == "" || result.PayloadDigest == "" {
			t.Fatalf("publish result %+v, want every digest", result)
		}
		if got := len(requests.snapshot()); got != 6 {
			t.Fatalf("registry received %d requests, want five uploads and the registration", got)
		}
	})

	t.Run("the body arrives slowly", func(t *testing.T) {
		t.Parallel()
		registry := startScriptedRegistry(t, fixture)
		requests := &recordedRegistryRequests{}
		registry.set(func(request *http.Request, conn net.Conn) {
			requests.record(request)
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		ags := startAGSWithTimeLimit(t, fixture, registry.addr, 5)
		body := publishBodyWithType(t, "slow-body")
		conn, err := tls.Dial("tcp", ags.Addr(), fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		header := fmt.Sprintf(
			"POST /v1/artifacts:publish HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
			ags.Addr(),
			len(body),
		)
		split := len(body) / 2
		if _, err := io.WriteString(conn, header); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(body[:split]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(4500 * time.Millisecond)
		if _, err := conn.Write(body[split:]); err != nil {
			t.Fatalf("send rest of body: %v", err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read publish answer: %v (got %q)", err, raw)
		}
		head, answer, ok := strings.Cut(string(raw), "\r\n\r\n")
		if !ok {
			t.Fatalf("AGS answer has no end of headers: %q", raw)
		}
		if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
			t.Fatalf("publish answer head %q, want 503", head)
		}
		if want := wantErrorBody(t, publishOutOfTimeNotRegisteredMessage); answer != want {
			t.Fatalf("publish answer body %q, want %q", answer, want)
		}
		if targets := requests.snapshot(); len(targets) != 0 {
			t.Fatalf("registry received %v, want no request", targets)
		}
	})
}

// The timeout failure log line says whether the registration was sent.
func TestAGSPublishOutOfTimeLogsWhetherRegistrationWasSent(t *testing.T) {
	fixture := newTLSFixture(t)

	t.Run("before the registration was sent", func(t *testing.T) {
		registry := startScriptedRegistry(t, fixture)
		requests := &recordedRegistryRequests{}
		registry.set(func(request *http.Request, conn net.Conn) {
			if index := requests.record(request); index == 1 {
				return
			}
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		ags := startAGSWithTimeLimit(t, fixture, registry.addr, 2)
		capture := captureProcessLog(t)
		capture.take()
		head, answer := publishAnswer(t, fixture, ags.Addr(), publishBodyWithType(t, "log-before-registration"))
		if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
			t.Fatalf("publish answer head %q body %q, want 503", head, answer)
		}
		requireOutOfTimeLog(t, capture.take(), "the upload of blob ", "this publish registered nothing")
	})

	t.Run("while it waited for the answer to the registration", func(t *testing.T) {
		registry := startScriptedRegistry(t, fixture)
		requests := &recordedRegistryRequests{}
		registry.set(func(request *http.Request, conn net.Conn) {
			requests.record(request)
			if request.Method == http.MethodPost {
				return
			}
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		ags := startAGSWithTimeLimit(t, fixture, registry.addr, 2)
		capture := captureProcessLog(t)
		capture.take()
		head, answer := publishAnswer(t, fixture, ags.Addr(), publishBodyWithType(t, "log-while-registration"))
		if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
			t.Fatalf("publish answer head %q body %q, want 503", head, answer)
		}
		requireOutOfTimeLog(t, capture.take(), "the registration of discovery record ", "while it waited for the answer to the registration")
	})
}

// flushingRegistry answers AGS's requests over TLS with ARS's certificate and
// can send the status line, headers and part of an answer's body, flush them,
// and wait for the request to end.
type flushingRegistry struct {
	t         *testing.T
	addr      string
	mu        sync.Mutex
	targets   []string
	discovery string
	answer    func(http.ResponseWriter, *http.Request, int)
}

func startFlushingRegistry(t *testing.T, fixture *tlsFixture, answer func(http.ResponseWriter, *http.Request, int)) *flushingRegistry {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(fixture.arsServerCertPath, fixture.arsServerKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	registry := &flushingRegistry{t: t, addr: listener.Addr().String(), answer: answer}
	server := &http.Server{Handler: http.HandlerFunc(registry.serve)}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("stand-in registry: %v", err)
		}
	}()
	t.Cleanup(func() { _ = server.Close() })
	return registry
}

func (r *flushingRegistry) serve(w http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		r.t.Errorf("read registry request body: %v", err)
		return
	}
	r.mu.Lock()
	r.targets = append(r.targets, request.Method+" "+request.URL.Path)
	index := len(r.targets)
	r.mu.Unlock()
	if request.Method == http.MethodPost && request.URL.Path == "/v1/artifacts:register" {
		var registration struct {
			DiscoveryDigest string `json:"discovery_digest"`
		}
		if err := json.Unmarshal(body, &registration); err != nil {
			r.t.Errorf("decode registration request: %v", err)
			return
		}
		r.mu.Lock()
		r.discovery = registration.DiscoveryDigest
		r.mu.Unlock()
	}
	r.answer(w, request, index)
}

func (r *flushingRegistry) snapshot() ([]string, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.targets...), r.discovery
}

func writePartialRegistryAnswer(t *testing.T, w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if _, err := io.WriteString(w, body[:len(body)/2]); err != nil {
		t.Errorf("write partial registry answer: %v", err)
		return
	}
	w.(http.Flusher).Flush()
}

func partialRegistryBody(errorText string) string {
	return `{"error":"` + errorText + `","digest":"` + labeledDigest("ee") + `","extra":"` + strings.Repeat("x", 32) + `"}`
}

// A publish that runs out of time in an upload after an earlier publish of the
// same request registered its artifact says only that this publish registered
// nothing, not that the artifact is not registered.
func TestAGSPublishOutOfTimeAfterAnEarlierPublishRegisteredSaysOnlyWhatThisPublishDid(t *testing.T) {
	fixture := newTLSFixture(t)
	registry := startScriptedRegistry(t, fixture)
	requests := &recordedRegistryRequests{}
	registry.set(func(request *http.Request, conn net.Conn) {
		if index := requests.record(request); index <= 6 {
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		}
	})
	ags := startAGSWithTimeLimit(t, fixture, registry.addr, 2)
	body := publishBodyWithType(t, "already-registered")
	firstHead, firstAnswer := publishAnswer(t, fixture, ags.Addr(), body)
	if statusLine(firstHead) != "HTTP/1.1 200 OK" {
		t.Fatalf("first publish head %q body %q, want 200", firstHead, firstAnswer)
	}
	targets := requests.snapshot()
	if len(targets) != 6 || targets[5] != http.MethodPost+" /v1/artifacts:register" {
		t.Fatalf("first publish sent %v, want five uploads and the registration", targets)
	}
	capture := captureProcessLog(t)
	capture.take()
	head, answer := publishAnswer(t, fixture, ags.Addr(), body)
	if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
		t.Fatalf("second publish head %q body %q, want 503", head, answer)
	}
	if want := wantErrorBody(t, publishOutOfTimeNotRegisteredMessage); answer != want {
		t.Fatalf("second publish body %q, want %q", answer, want)
	}
	if strings.Contains(answer, "artifact is not registered") {
		t.Fatalf("second publish answer %q says the artifact is not registered", answer)
	}
	targets = requests.snapshot()
	if len(targets) != 7 || !strings.HasPrefix(targets[6], http.MethodPut+" /v1/blobs/sha256:") {
		t.Fatalf("second publish sent %v, want only its first upload", targets[6:])
	}
	logText := capture.take()
	events := artifactRegistryFailureEventsFromLog(t, logText)
	if len(events) != 1 {
		t.Fatalf("logged %d artifact_registry_failure events, want 1: %q", len(events), logText)
	}
	operation, _ := events[0]["operation"].(string)
	logged, _ := events[0]["error"].(string)
	if !strings.HasPrefix(operation, "the upload of blob sha256:") ||
		!strings.Contains(logged, "before this publish sent its registration") ||
		!strings.Contains(logged, "this publish registered nothing") ||
		strings.Contains(logText, "artifact is not registered") {
		t.Fatalf("logged %v, want the upload step, this publish registered nothing, and no claim that the artifact is not registered", events[0])
	}
}

// A refusal whose body AGS could not read whole because its own time was over
// gets the answer for a publish that ran out of time, while an answer a whole
// read or a body that breaks off while its own time remains keeps the refusal.
func TestAGSPublishWithARegistryAnswerCutOffByItsOwnTime(t *testing.T) {
	fixture := newTLSFixture(t)

	for rowIndex, row := range []struct {
		name         string
		status       int
		refusedIndex int
		wantUnknown  bool
		wantLogged   string
	}{
		{"409 to the registration", http.StatusConflict, 6, true, "while it waited for the answer to the registration"},
		{"500 to the registration", http.StatusInternalServerError, 6, true, "while it waited for the answer to the registration"},
		{"503 to the third upload", http.StatusServiceUnavailable, 3, false, "before this publish sent its registration"},
	} {
		t.Run(row.name, func(t *testing.T) {
			fullBody := partialRegistryBody("partial refusal " + row.name)
			half := fullBody[:len(fullBody)/2]
			registry := startFlushingRegistry(t, fixture, func(w http.ResponseWriter, request *http.Request, index int) {
				if index < row.refusedIndex {
					w.WriteHeader(http.StatusCreated)
					return
				}
				if index > row.refusedIndex {
					t.Errorf("registry received request %d after the refusal %d", index, row.refusedIndex)
					return
				}
				writePartialRegistryAnswer(t, w, row.status, fullBody)
				<-request.Context().Done()
			})
			ags := startAGSWithTimeLimit(t, fixture, registry.addr, 2)
			capture := captureProcessLog(t)
			capture.take()
			body := publishBodyWithType(t, fmt.Sprintf("cut-off-refusal-%d", rowIndex))
			head, answer := publishAnswer(t, fixture, ags.Addr(), body)
			if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
				t.Fatalf("publish answer head %q, want 503", head)
			}
			wantMessage := publishOutOfTimeNotRegisteredMessage
			if row.wantUnknown {
				wantMessage = publishOutOfTimeUnknownMessage
			}
			if want := wantErrorBody(t, wantMessage); answer != want {
				t.Fatalf("publish answer body %q, want %q", answer, want)
			}
			if strings.Contains(answer, "artifact is not registered") {
				t.Fatalf("publish answer %q says the artifact is not registered", answer)
			}
			targets, discovery := registry.snapshot()
			if len(targets) != row.refusedIndex {
				t.Fatalf("registry received %v, want only the %d requests up to the refusal", targets, row.refusedIndex)
			}
			var wantOperation string
			if row.refusedIndex == 6 {
				if targets[5] != http.MethodPost+" /v1/artifacts:register" {
					t.Fatalf("registry request 6 is %q, want the registration", targets[5])
				}
				wantOperation = "the registration of discovery record " + discovery
			} else {
				wantOperation = "the upload of blob " + strings.TrimPrefix(targets[2], http.MethodPut+" /v1/blobs/")
			}
			events := artifactRegistryFailureEventsFromLog(t, capture.take())
			if len(events) != 1 {
				t.Fatalf("logged %d artifact_registry_failure events, want 1", len(events))
			}
			event := events[0]
			operation, _ := event["operation"].(string)
			logged, _ := event["error"].(string)
			if operation != wantOperation ||
				event["status"] != float64(row.status) ||
				event["answer_bytes"] != float64(len(half)) ||
				event["registry_error"] != nil || event["registry_digest"] != nil ||
				!strings.Contains(logged, "AGS ran out of time") ||
				!strings.Contains(logged, row.wantLogged) ||
				strings.Contains(logged, "artifact is not registered") {
				t.Fatalf("logged %v, want operation %q, status %d, %d answer bytes and AGS's own time over", event, wantOperation, row.status, len(half))
			}
		})
	}

	t.Run("a closed connection while AGS's own time remains keeps the refusal", func(t *testing.T) {
		fullBody := partialRegistryBody("closed connection refusal")
		half := fullBody[:len(fullBody)/2]
		registry := startFlushingRegistry(t, fixture, func(w http.ResponseWriter, request *http.Request, index int) {
			if index < 6 {
				w.WriteHeader(http.StatusCreated)
				return
			}
			if index == 6 {
				writePartialRegistryAnswer(t, w, http.StatusInternalServerError, fullBody)
				panic(http.ErrAbortHandler)
			}
			t.Errorf("registry received request %d after the closed refusal", index)
		})
		ags := startAGSWithTimeLimit(t, fixture, registry.addr, 5)
		capture := captureProcessLog(t)
		capture.take()
		head, answer := publishAnswer(t, fixture, ags.Addr(), publishBodyWithType(t, "closed-refusal"))
		if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
			t.Fatalf("publish answer head %q body %q, want 503", head, answer)
		}
		targets, discovery := registry.snapshot()
		if len(targets) != 6 {
			t.Fatalf("registry received %v, want five uploads and the registration", targets)
		}
		wantOperation := "the registration of discovery record " + discovery
		wantMessage := "the artifact registry answered 500 to " + wantOperation + "; publish again once the artifact registry is healthy"
		if want := wantErrorBody(t, wantMessage); answer != want {
			t.Fatalf("publish answer body %q, want %q", answer, want)
		}
		logText := capture.take()
		events := artifactRegistryFailureEventsFromLog(t, logText)
		if len(events) != 1 {
			t.Fatalf("logged %d artifact_registry_failure events, want 1: %q", len(events), logText)
		}
		event := events[0]
		operation, _ := event["operation"].(string)
		if operation != wantOperation ||
			event["status"] != float64(http.StatusInternalServerError) ||
			event["answer_bytes"] != float64(len(half)) ||
			event["error"] != nil ||
			strings.Contains(logText, "AGS ran out of time") {
			t.Fatalf("logged %v, want the refusal of %q with status 500 and %d answer bytes, not AGS's own timeout", event, wantOperation, len(half))
		}
	})

	t.Run("a client timeout while AGS's own time remains keeps the refusal", func(t *testing.T) {
		fullBody := partialRegistryBody("client timeout refusal")
		half := fullBody[:len(fullBody)/2]
		registry := startFlushingRegistry(t, fixture, func(w http.ResponseWriter, request *http.Request, index int) {
			if index < 3 {
				w.WriteHeader(http.StatusCreated)
				return
			}
			if index == 3 {
				writePartialRegistryAnswer(t, w, http.StatusServiceUnavailable, fullBody)
				<-request.Context().Done()
				return
			}
			t.Errorf("registry received request %d after the slow upload", index)
		})
		ags := startAGSWithTimeouts(t, fixture, registry.addr, 5, 5, 1)
		capture := captureProcessLog(t)
		capture.take()
		head, answer := publishAnswer(t, fixture, ags.Addr(), publishBodyWithType(t, "client-timeout-refusal"))
		if statusLine(head) != "HTTP/1.1 503 Service Unavailable" {
			t.Fatalf("publish answer head %q body %q, want 503", head, answer)
		}
		targets, _ := registry.snapshot()
		if len(targets) != 3 {
			t.Fatalf("registry received %v, want two uploads and the slow third upload", targets)
		}
		wantOperation := "the upload of blob " + strings.TrimPrefix(targets[2], http.MethodPut+" /v1/blobs/")
		wantMessage := "the artifact registry answered 503 to " + wantOperation + "; publish again once the artifact registry is healthy"
		if want := wantErrorBody(t, wantMessage); answer != want {
			t.Fatalf("publish answer body %q, want %q", answer, want)
		}
		logText := capture.take()
		events := artifactRegistryFailureEventsFromLog(t, logText)
		if len(events) != 1 {
			t.Fatalf("logged %d artifact_registry_failure events, want 1: %q", len(events), logText)
		}
		event := events[0]
		operation, _ := event["operation"].(string)
		if operation != wantOperation ||
			event["status"] != float64(http.StatusServiceUnavailable) ||
			event["answer_bytes"] != float64(len(half)) ||
			event["error"] != nil ||
			strings.Contains(logText, "AGS ran out of time") {
			t.Fatalf("logged %v, want the refusal of %q with status 503 and %d answer bytes, not AGS's own timeout", event, wantOperation, len(half))
		}
	})
}

// Publishing the same request twice to the real ARS of the tests succeeds
// both times with the same answer and the same digests.
func TestPublishingTheSameRequestAgainSucceedsWithTheSameDigests(t *testing.T) {
	stack := startDependencyStack(t)
	defer stack.shutdownAll(t)
	body := mustMarshalJSON(t, buildPublishRequestBody(t, stack))
	publish := func() ([]byte, publishResponse) {
		response := doJSONRequest(
			t,
			stack.ags.Addr(),
			http.MethodPost,
			"/v1/artifacts:publish",
			stack.fixture.clientTLSConfigForServer(t, stack.fixture.agsServerName, operatorCallerPath, false),
			body,
		)
		defer response.Body.Close()
		answer := mustReadBody(t, response.Body)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("publish answered %d %s", response.StatusCode, answer)
		}
		var result publishResponse
		if err := json.Unmarshal(answer, &result); err != nil {
			t.Fatalf("decode publish answer %q: %v", answer, err)
		}
		return answer, result
	}
	firstAnswer, first := publish()
	secondAnswer, second := publish()
	if first != second {
		t.Fatalf("publishing the same request again got %+v, want the first result %+v", second, first)
	}
	if !bytes.Equal(firstAnswer, secondAnswer) {
		t.Fatalf("publishing the same request again answered %s, want %s", secondAnswer, firstAnswer)
	}
}
