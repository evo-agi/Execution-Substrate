package app_test

// What AGS does when its own publish time ends: it begins no further upload
// or registration, answers 503 artifact_registry_unavailable with a complete
// JSON body, and logs why. The stand-in registry delays or withholds answers
// under ARS's certificate, and the real ARS of the tests shows that publishing
// the same request again is safe.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	publishOutOfTimeNotRegisteredMessage = "AGS ran out of time before the registration was sent, so the artifact is not registered: " +
		"publish the same request again"
	publishOutOfTimeUnknownMessage = "AGS ran out of time while it waited for the answer to the registration, so it does not know " +
		"whether the artifact is registered: publish the same request again"
)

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
				t.Fatalf("publish answer head %q, want 503", head)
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
		requireOutOfTimeLog(t, capture.take(), "the upload of blob ", "before the registration was sent")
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
