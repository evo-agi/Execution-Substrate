package app_test

// What AGS does with the artifact registry's answers, seen from outside: AGS
// runs in this process and talks to a stand-in registry that answers each
// request with raw HTTP over TLS under ARS's certificate, so it can send any
// status line, header or body, or cut the connection. Adopted from red-team
// E's probes on #117 (hypothesis 11 and RT117-3).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"testing"
	"time"

	agsapp "execution-substrate/ags/app"
	agsconfig "execution-substrate/ags/config"
	arscontract "execution-substrate/ars/contract"
)

// registryCanary marks every byte the stand-in registry controls.
const registryCanary = "CANARY-7f3a9c"

// scriptedRegistry serves raw HTTP/1.1 over TLS with ARS's certificate. It
// answers /health as a healthy ARS does; script gets every other request,
// parsed, and the raw connection.
type scriptedRegistry struct {
	addr   string
	mu     sync.Mutex
	script func(request *http.Request, conn net.Conn)
}

func startScriptedRegistry(t *testing.T, fixture *tlsFixture) *scriptedRegistry {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(fixture.arsServerCertPath, fixture.arsServerKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	registry := &scriptedRegistry{addr: listener.Addr().String()}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				for {
					_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
					request, err := http.ReadRequest(reader)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, request.Body)
					registry.mu.Lock()
					script := registry.script
					registry.mu.Unlock()
					switch {
					case request.URL.Path == "/health":
						writeRaw(conn, rawAnswer("200 OK", "Content-Type: application/json\r\n", `{"status":"healthy","ready":true}`))
					case script == nil:
						writeRaw(conn, rawAnswer("201 Created", "", ""))
					default:
						script(request, conn)
					}
				}
			}()
		}
	}()
	return registry
}

func (r *scriptedRegistry) set(script func(request *http.Request, conn net.Conn)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.script = script
}

func writeRaw(conn net.Conn, text string) {
	_, _ = io.WriteString(conn, text)
}

func rawAnswer(status string, headers string, body string) string {
	return fmt.Sprintf("HTTP/1.1 %s\r\n%sContent-Length: %d\r\n\r\n%s", status, headers, len(body), body)
}

// logCapture collects what the process logs while a test runs.
type logCapture struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (c *logCapture) Write(data []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buffer.Write(data)
}

func (c *logCapture) take() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	text := c.buffer.String()
	c.buffer.Reset()
	return text
}

func captureProcessLog(t *testing.T) *logCapture {
	t.Helper()
	capture := &logCapture{}
	previous := log.Writer()
	log.SetOutput(capture)
	t.Cleanup(func() { log.SetOutput(previous) })
	return capture
}

// startAGSAgainst starts AGS in this process with registryAddr as its
// artifact registry.
func startAGSAgainst(t *testing.T, fixture *tlsFixture, registryAddr string) *agsapp.App {
	t.Helper()
	return startAGSWithTimeLimit(t, fixture, registryAddr, 5)
}

// startAGSWithTimeLimit is startAGSAgainst with another time limit, for a test
// whose requests a busy machine doesn't finish in 5 seconds.
func startAGSWithTimeLimit(t *testing.T, fixture *tlsFixture, registryAddr string, seconds int) *agsapp.App {
	t.Helper()
	service, err := agsapp.New(agsconfig.Config{
		HTTP:          agsconfig.HTTPConfig{BindAddress: "127.0.0.1", Port: 0, ReadTimeoutSeconds: seconds, WriteTimeoutSeconds: seconds, ShutdownTimeoutSeconds: 5},
		TLS:           agsconfig.TLSConfig{CertFile: fixture.agsServerCertPath, KeyFile: fixture.agsServerKeyPath, ClientCAFile: fixture.clientCAPath},
		Security:      agsconfig.SecurityConfig{BootstrapIssuerCommonName: fixture.bootstrapCACN},
		Authorization: agsconfig.AuthorizationConfig{AllowedSPIFFEPathPrefixes: []string{operatorCallerPath}},
		Dependencies: agsconfig.DependenciesConfig{ArtifactRegistry: agsconfig.DependencyConfig{
			BaseURL: "https://" + registryAddr, ServerName: fixture.arsServerName,
			ClientCertFile: fixture.agsClientCertPath, ClientKeyFile: fixture.agsClientKeyPath, RootCAFile: fixture.runtimeCAPath, TimeoutSeconds: seconds,
		}},
		Signer:      agsconfig.SignerConfig{Algorithm: "ed25519", KeyID: fixture.agsKeyID, KeyName: "ags-signing-1", PublicKeyHex: fixture.agsPublicKeyHex},
		SecretStore: fixture.agsStore.Config(),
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

// publishBodyWithType is a valid publish request whose artifact type, and so
// artifact digest, is "static-service-" + suffix.
func publishBodyWithType(t *testing.T, suffix string) []byte {
	t.Helper()
	body := buildPublishRequestBody(t, &publishedStack{intentDigest: labeledDigest("aa"), derivationSpecDigest: labeledDigest("bb"), outputID: "runtime"})
	body["artifact"].(map[string]any)["artifact_type"] = "static-service-" + suffix
	return mustMarshalJSON(t, body)
}

// publishRaw returns AGS's whole answer: status line, headers and body.
func publishRaw(t *testing.T, fixture *tlsFixture, agsAddr string, body []byte) string {
	t.Helper()
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false)}}
	defer client.CloseIdleConnections()
	request, err := http.NewRequest(http.MethodPost, "https://"+agsAddr+"/v1/artifacts:publish", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	defer response.Body.Close()
	dump, err := httputil.DumpResponse(response, true)
	if err != nil {
		t.Fatal(err)
	}
	return string(dump)
}

// No byte the artifact registry controls reaches AGS's answer to a
// publisher, whatever the registry answers: its body, status text, headers,
// a long or malformed answer, a cut connection, a redirect, or a 409 or 201
// that names something else (contracts.md section 5). In AGS's log, such
// bytes appear only in the fields documented for them, each cut at 512
// bytes, and the route of a redirect AGS's client followed.
func TestNoRegistryTextReachesThePublisher(t *testing.T) {
	fixture := newTLSFixture(t)
	registry := startScriptedRegistry(t, fixture)
	ags := startAGSAgainst(t, fixture, registry.addr)
	capture := captureProcessLog(t)

	long := strings.Repeat("x", 70<<10)
	jsonAnswer := func(errorText string, digest string) string {
		data, _ := json.Marshal(arscontract.ArtifactErrorResponse{Error: errorText, Digest: digest, ArtifactDigest: digest})
		return string(data)
	}
	onUpload := func(answer string) func(*http.Request, net.Conn) {
		return func(request *http.Request, conn net.Conn) {
			if request.Method == http.MethodPut {
				writeRaw(conn, answer)
				return
			}
			writeRaw(conn, rawAnswer("201 Created", "", `{"registered":true}`))
		}
	}
	onRegister := func(answer string) func(*http.Request, net.Conn) {
		return func(request *http.Request, conn net.Conn) {
			if request.Method == http.MethodPost {
				writeRaw(conn, answer)
				return
			}
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		}
	}
	redirectTo := func(status string, location string) func(*http.Request, net.Conn) {
		return func(request *http.Request, conn net.Conn) {
			switch {
			case strings.Contains(request.URL.Path, registryCanary):
				writeRaw(conn, rawAnswer("404 Not Found", "", registryCanary+" body of the redirect target"))
			case request.Method == http.MethodPut:
				writeRaw(conn, rawAnswer(status, "Location: "+location+"\r\n", registryCanary+" redirect body"))
			default:
				writeRaw(conn, rawAnswer("201 Created", "", ""))
			}
		}
	}
	allowedLogFields := map[string]bool{"registry_error": true, "error": true, "route": true}

	for index, c := range []struct {
		name   string
		script func(*http.Request, net.Conn)
	}{
		{"upload 500, canary in a JSON error and digest", onUpload(rawAnswer("500 Internal Server Error", "Content-Type: application/json\r\n", jsonAnswer(registryCanary+" internal path /var/lib/ars", registryCanary)))},
		{"upload 500, canary as plain text", onUpload(rawAnswer("500 Internal Server Error", "", registryCanary+" plain"))},
		{"upload 500, canary in the status text", onUpload(rawAnswer("500 "+registryCanary, "", ""))},
		{"upload 599, canary in ten headers", onUpload(rawAnswer("599 Odd", "Warning: "+registryCanary+"\r\nRetry-After: "+registryCanary+"\r\nWWW-Authenticate: "+registryCanary+"\r\nLocation: /"+registryCanary+"\r\nContent-Type: "+registryCanary+"\r\ntraceparent: "+registryCanary+"\r\nServer: "+registryCanary+"\r\nX-Request-Id: "+registryCanary+"\r\nSet-Cookie: c="+registryCanary+"\r\nVia: "+registryCanary+"\r\n", ""))},
		{"upload 500, 70 KiB answer, canary at both ends", onUpload(rawAnswer("500 Internal Server Error", "", registryCanary+long+registryCanary))},
		{"upload 500, JSON error of 70 KiB starting with the canary", onUpload(rawAnswer("500 Internal Server Error", "", jsonAnswer(registryCanary+long, "")))},
		{"upload answer with a malformed header line", onUpload("HTTP/1.1 500 Internal Server Error\r\n" + registryCanary + " no colon here\r\n\r\n")},
		{"upload answer cut after the canary", func(request *http.Request, conn net.Conn) {
			writeRaw(conn, "HTTP/1.1 500 Internal Server Error\r\nX-Partial: "+registryCanary)
			_ = conn.Close()
		}},
		{"upload 302 to a path with the canary on the registry", redirectTo("302 Found", "/"+registryCanary+"/moved")},
		{"upload 307 to a path with the canary on the registry", redirectTo("307 Temporary Redirect", "/"+registryCanary+"/moved")},
		{"upload 302 to another host named by the canary", redirectTo("302 Found", "https://"+strings.ToLower(registryCanary)+".invalid/"+registryCanary)},
		{"upload 302 to plain http on a closed port", redirectTo("302 Found", "http://127.0.0.1:1/"+registryCanary)},
		{"registration 409, the conflict error for another digest named by the canary", onRegister(rawAnswer("409 Conflict", "Content-Type: application/json\r\n", `{"error":"`+arscontract.ArtifactAlreadyRegisteredError+`","artifact_digest":"`+registryCanary+`"}`))},
		{"registration 500, canary in a JSON error", onRegister(rawAnswer("500 Internal Server Error", "Content-Type: application/json\r\n", jsonAnswer(registryCanary, registryCanary)))},
		{"registration 201 with the canary in its body and headers", onRegister(rawAnswer("201 Created", "X-Info: "+registryCanary+"\r\n", `{"registered":true,"artifact_digest":"`+registryCanary+`"}`))},
	} {
		registry.set(c.script)
		capture.take()
		answer := publishRaw(t, fixture, ags.Addr(), publishBodyWithType(t, fmt.Sprintf("canary-%d", index)))
		if strings.Contains(strings.ToLower(answer), strings.ToLower(registryCanary)) {
			t.Fatalf("%s: registry text reached AGS's answer:\n%s", c.name, answer)
		}
		time.Sleep(50 * time.Millisecond)
		for _, line := range strings.Split(capture.take(), "\n") {
			if !strings.Contains(strings.ToLower(line), strings.ToLower(registryCanary)) {
				continue
			}
			start := strings.Index(line, "{")
			var event map[string]any
			if start < 0 || json.Unmarshal([]byte(line[start:]), &event) != nil {
				t.Fatalf("%s: registry text in a log line that is not one JSON event: %q", c.name, line)
			}
			for key, value := range event {
				text, isText := value.(string)
				if !isText || !strings.Contains(strings.ToLower(text), strings.ToLower(registryCanary)) {
					continue
				}
				if !allowedLogFields[key] || (key != "route" && len(text) > 512) {
					t.Fatalf("%s: registry text in log field %v.%s (%d bytes), want only registry_error or error (at most 512 bytes) or a followed redirect's route", c.name, event["event"], key, len(text))
				}
			}
		}
	}
}

// contracts.md section 5: AGS does not read the fields of a registry answer
// longer than 64 KiB, and a longer health answer, or one with anything but
// white space after its JSON document, does not count as healthy. Red-team E
// on #117 (RT117-3) found AGS ready on a long health answer that started with
// a healthy document, and answering 409 artifact_fact_conflict, and logging
// the error, from a long refusal.
func TestAGSReadsNoFieldOfALongerRegistryAnswerEndToEnd(t *testing.T) {
	fixture := newTLSFixture(t)
	padding := strings.Repeat(" ", 70<<10)

	t.Run("health", func(t *testing.T) {
		certificate, err := tls.LoadX509KeyPair(fixture.arsServerCertPath, fixture.arsServerKeyPath)
		if err != nil {
			t.Fatal(err)
		}
		listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		body := ""
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		})}
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() { _ = server.Close() })
		ags := startAGSAgainst(t, fixture, listener.Addr().String())
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: fixture.clientTLSConfigForServer(t, fixture.agsServerName, operatorCallerPath, false)}}
		healthy := `{"status":"healthy","ready":true}`
		for _, c := range []struct {
			name, body string
			ready      bool
		}{
			{"a healthy document alone", healthy, true},
			{"a healthy document, 70 KiB of spaces, then text that is not JSON", healthy + padding + "not json", false},
			{"a healthy document, then text that is not JSON", healthy + " not json", false},
		} {
			mu.Lock()
			body = c.body
			mu.Unlock()
			response, err := client.Get("https://" + ags.Addr() + "/health")
			if err != nil {
				t.Fatal(err)
			}
			var health struct {
				Ready bool `json:"ready"`
			}
			decodeErr := json.NewDecoder(response.Body).Decode(&health)
			response.Body.Close()
			if decodeErr != nil || health.Ready != c.ready {
				t.Fatalf("registry health answer %s (%d bytes): AGS ready = %v (%v), want %v", c.name, len(c.body), health.Ready, decodeErr, c.ready)
			}
		}
	})

	t.Run("refusals", func(t *testing.T) {
		registry := startScriptedRegistry(t, fixture)
		ags := startAGSAgainst(t, fixture, registry.addr)
		capture := captureProcessLog(t)

		first := publishRaw(t, fixture, ags.Addr(), publishBodyWithType(t, "long-refusal"))
		var published publishResponse
		if err := json.Unmarshal([]byte(first[strings.Index(first, "\r\n\r\n")+4:]), &published); err != nil || published.ArtifactDigest == "" {
			t.Fatalf("setup publish: %v %s", err, first)
		}
		conflict := `{"error":"` + arscontract.ArtifactAlreadyRegisteredError + `","artifact_digest":"` + published.ArtifactDigest + `"}`
		for _, c := range []struct {
			name, answer, status string
		}{
			{"the conflict document alone", conflict, "409 Conflict"},
			{"the conflict document, then 70 KiB of spaces", conflict + padding, "503 Service Unavailable"},
		} {
			registry.set(func(request *http.Request, conn net.Conn) {
				if request.Method == http.MethodPost {
					writeRaw(conn, rawAnswer("409 Conflict", "Content-Type: application/json\r\n", c.answer))
					return
				}
				writeRaw(conn, rawAnswer("201 Created", "", ""))
			})
			if answer := publishRaw(t, fixture, ags.Addr(), publishBodyWithType(t, "long-refusal")); !strings.HasPrefix(answer, "HTTP/1.1 "+c.status+"\r\n") {
				t.Fatalf("registration refusal %s (%d bytes): AGS answered %q, want %s", c.name, len(c.answer), strings.SplitN(answer, "\r\n", 2)[0], c.status)
			}
		}

		capture.take()
		refusal := `{"error":"` + registryCanary + ` registry text","digest":"` + labeledDigest("cd") + `"}` + padding
		registry.set(func(request *http.Request, conn net.Conn) {
			if request.Method == http.MethodPut {
				writeRaw(conn, rawAnswer("500 Internal Server Error", "Content-Type: application/json\r\n", refusal))
				return
			}
			writeRaw(conn, rawAnswer("201 Created", "", ""))
		})
		_ = publishRaw(t, fixture, ags.Addr(), publishBodyWithType(t, "long-refusal-2"))
		time.Sleep(50 * time.Millisecond)
		events := 0
		for _, line := range strings.Split(capture.take(), "\n") {
			if !strings.Contains(line, "artifact_registry_failure") {
				continue
			}
			events++
			if !strings.Contains(line, `"answer_truncated":true`) || strings.Contains(line, `"registry_error"`) || strings.Contains(line, `"registry_digest"`) {
				t.Fatalf("log event for an upload refusal of %d bytes: %s, want it cut and no field read", len(refusal), line)
			}
		}
		if events != 1 {
			t.Fatalf("logged %d artifact_registry_failure events for the long upload refusal, want 1", events)
		}
	})
}
