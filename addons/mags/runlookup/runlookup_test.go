package runlookup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"execution-substrate/internal/observability"
	"execution-substrate/internal/secretstore/secretstoretest"
)

const active = `{"active":true,"run":{"id":"run-0123456789abcdef"},"scope":"coding","expires_at":"2027-01-02T15:04:05Z"}`

// platform is a server that answers questions, and the settings of a client
// that may ask it.
func platform(t *testing.T, answer http.HandlerFunc) (*httptest.Server, Settings) {
	t.Helper()
	server := httptest.NewUnstartedServer(answer)
	login := secretstoretest.NewLoginCertificate(t, "mags")
	clients := x509.NewCertPool()
	clients.AppendCertsFromPEM(login.CA)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients}
	server.Config.ErrorLog = nil
	server.StartTLS()
	t.Cleanup(server.Close)

	folder := t.TempDir()
	write := func(name string, content []byte) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return server, Settings{
		URL: server.URL + "/v1/executions:lookup", ServerName: "example.com", Timeout: 5 * time.Second,
		ClientCertFile: write("client.crt", login.Certificate), ClientKeyFile: write("client.key", login.Key),
		RootCAFile: write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
	}
}

func client(t *testing.T, settings Settings) *Client {
	t.Helper()
	c, err := New("mags", settings)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func says(answer string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, answer) }
}

func TestTheQuestion(t *testing.T) {
	t.Parallel()

	var question atomic.Pointer[string]
	_, settings := platform(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		text := r.Method + " " + r.RequestURI + " " + r.Header.Get("Content-Type") + " " + string(body)
		if r.Header["Idempotency-Key"] != nil {
			text += " with an Idempotency-Key"
		}
		if r.Header["Accept-Encoding"] != nil {
			text += " with an Accept-Encoding"
		}
		if r.Header.Get(observability.TraceParentHeader) == "" {
			text += " with nothing that joins the two logs"
		}
		question.Store(&text)
		_, _ = io.WriteString(w, active)
	})
	c := client(t, settings)
	for wait, want := range map[time.Duration]string{
		0:       "token=a.b%2Bc_d%3D%3D",
		MaxWait: "token=a.b%2Bc_d%3D%3D&wait=15",
	} {
		answer, err := c.Ask(t.Context(), "a.b+c_d==", wait)
		expires := time.Date(2027, 1, 2, 15, 4, 5, 0, time.UTC)
		if err != nil || answer != (Answer{Active: true, RunID: "run-0123456789abcdef", Scope: "coding", ExpiresAt: expires}) {
			t.Errorf("%+v, %v", answer, err)
		}
		if got := *question.Load(); got != "POST /v1/executions:lookup application/x-www-form-urlencoded "+want {
			t.Errorf("the question is %s", got)
		}
	}
}

func TestTheAnswer(t *testing.T) {
	t.Parallel()

	for body, want := range map[string]string{
		active:             "",
		`{"active":false}`: "",
		// What a platform adds later changes nothing.
		`{"active":false,"reason":"over"}`:              "",
		strings.Replace(active, "{", `{"tenant":1,`, 1): "",

		``:                  "the answer is not a JSON object",
		`[]`:                "the answer is not a JSON object",
		active + active:     "the answer is not a JSON object",
		`null`:              `the answer does not say "active" with true or false`,
		`{}`:                `the answer does not say "active" with true or false`,
		`{"active":"true"}`: `the answer does not say "active" with true or false`,
		`{"active":null}`:   `the answer does not say "active" with true or false`,
		`{"active":1}`:      `the answer does not say "active" with true or false`,
		`{"Active":true}`:   `the answer does not say "active" with true or false`,

		strings.Replace(active, `"run"`, `"Run"`, 1):                                          "the answer names no run.id and scope",
		strings.Replace(active, `"id"`, `"ID"`, 1):                                            "the answer names no run.id and scope",
		strings.Replace(active, `{"id":"run-0123456789abcdef"}`, `"run-0123456789abcdef"`, 1): "the answer names no run.id and scope",
		strings.Replace(active, "run-0123456789abcdef", "../run", 1):                          "the answer names no run.id and scope",
		strings.Replace(active, `"run-0123456789abcdef"`, `17`, 1):                            "the answer names no run.id and scope",
		strings.Replace(active, `"coding"`, `""`, 1):                                          "the answer names no run.id and scope",
		strings.Replace(active, `"coding"`, `"Coding"`, 1):                                    "the answer names no run.id and scope",
		strings.Replace(active, `,"expires_at":"2027-01-02T15:04:05Z"`, "", 1):                "the answer has no expires_at",
		strings.Replace(active, "05Z", "05.5Z", 1):                                            "the answer has no expires_at",
		strings.Replace(active, "05Z", "05+01:00", 1):                                         "the answer has no expires_at",
	} {
		answer, err := parse([]byte(body))
		if want == "" {
			if err != nil || answer.Active != strings.Contains(body, "true") {
				t.Errorf("%s: %+v, %v", body, answer, err)
			}
		} else if err == nil || !strings.HasPrefix(err.Error(), want) || answer != (Answer{}) {
			t.Errorf("%s: %+v, %v", body, answer, err)
		}
	}
}

// Every status but 200 says nothing about the run, whatever the body says.
func TestOnlyA200IsAnAnswer(t *testing.T) {
	t.Parallel()

	var asked atomic.Int32
	_, settings := platform(t, func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		switch token := r.PostFormValue("token"); token {
		case "redirect":
			http.Redirect(w, r, "/v1/other", http.StatusTemporaryRedirect)
		case "long":
			_, _ = io.WriteString(w, active+strings.Repeat(" ", 65537-len(active)))
		case "cut":
			w.Header().Set("Content-Length", "1000")
			_, _ = io.WriteString(w, active)
		case "header":
			w.Header().Set("X-Long", strings.Repeat("a", 2*maxAnswerHeaderBytes))
			_, _ = io.WriteString(w, active)
		default:
			w.WriteHeader(map[string]int{"created": 201, "refused": 403, "busy": 429, "away": 503}[token])
			_, _ = io.WriteString(w, active)
		}
	})
	c := client(t, settings)
	for token, want := range map[string]string{
		"redirect": "the answer has status 307",
		"created":  "the answer has status 201",
		"refused":  "the answer has status 403",
		"busy":     "the answer has status 429",
		"away":     "the answer has status 503",
		"long":     "the answer is longer than 65536 bytes",
		"cut":      "read the answer: the connection ended before the whole answer was there",
		"header":   "the server's answer cannot be read",
	} {
		before := asked.Load()
		answer, err := c.Ask(t.Context(), token, 0)
		if err == nil || !strings.HasPrefix(err.Error(), want) || answer != (Answer{}) {
			t.Errorf("%s: %+v, %v", token, answer, err)
		}
		if got := asked.Load() - before; got != 1 {
			t.Errorf("%s: asked %d times", token, got)
		}
	}
}

// An error of a question ends in the log. net/http quotes there what it cannot
// read, and the platform knows the identity.
func TestNoErrorQuotesThePlatform(t *testing.T) {
	t.Parallel()

	const identity = "eyJhbGciOi.the-identity.c2lnbmF0dXJl"
	const broken, short = "the server's answer cannot be read", "the connection ended before the whole answer was there"
	for sends, want := range map[string]string{
		identity + "\r\n\r\n":                                                                broken,
		"HTTP/1.1 " + identity + " OK\r\n\r\n":                                               broken,
		"HTTP/" + identity + " 200 OK\r\n\r\n":                                               broken,
		"HTTP/1.1 200 OK\r\n" + identity + "\r\n\r\n":                                        broken,
		"HTTP/1.1 200 OK\r\nContent-Length: " + identity + "\r\n\r\n":                        broken,
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: " + identity + "\r\n\r\n":                     broken,
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + identity + "\r\n":          "read the answer: " + broken,
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + identity + "\r\n\r\n": "read the answer: " + broken,
		"HTTP/1.1 200 OK\r\nA: " + identity:                                                  short,
		"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + identity:                          "read the answer: " + short,
		"HTTP/1.1 200 OK\r\nContent-Length: 36\r\n\r\n" + identity:                           "the answer is not a JSON object",
		"HTTP/1.1 500 " + identity + "\r\nContent-Length: 0\r\n\r\n":                         "the answer has status 500",
		"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"active\":true}":                     "the answer names no run.id and scope of 1 to 63 lower-case letters, digits and hyphens",
	} {
		_, settings := platform(t, func(w http.ResponseWriter, _ *http.Request) {
			connection, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer connection.Close()
			_, _ = io.WriteString(connection, sends)
		})
		if answer, err := client(t, settings).Ask(t.Context(), identity, 0); err == nil || err.Error() != want || answer != (Answer{}) {
			t.Errorf("%q: %+v, %v, want %s", sends, answer, err, want)
		}
	}
}

func TestTheLongestAnswer(t *testing.T) {
	t.Parallel()

	_, settings := platform(t, says(active+strings.Repeat(" ", 65536-len(active))))
	if answer, err := client(t, settings).Ask(t.Context(), "token", 0); err != nil || !answer.Active {
		t.Errorf("%+v, %v", answer, err)
	}
}

func TestEachSideChecksTheOther(t *testing.T) {
	t.Parallel()

	server, settings := platform(t, says(active))
	if _, err := client(t, settings).Ask(t.Context(), "token", 0); err != nil {
		t.Error(err)
	}
	wrong := settings
	wrong.ServerName = "other.example"
	if _, err := client(t, wrong).Ask(t.Context(), "token", 0); !errors.As(err, new(x509.HostnameError)) {
		t.Errorf("a server with another name: %v", err)
	}
	other := secretstoretest.NewLoginCertificate(t, "mags")
	wrong = settings
	wrong.RootCAFile = filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(wrong.RootCAFile, other.CA, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client(t, wrong).Ask(t.Context(), "token", 0); !errors.As(err, new(x509.UnknownAuthorityError)) {
		t.Errorf("a server of another CA: %v", err)
	}
	old, settings12 := platform(t, says(active))
	old.TLS.MaxVersion = tls.VersionTLS12
	if _, err := client(t, settings12).Ask(t.Context(), "token", 0); err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Errorf("a server with TLS 1.2 only: %v", err)
	}
	// The error of a refused client certificate comes with the first read.
	server.TLS.ClientCAs = x509.NewCertPool()
	if _, err := client(t, settings).Ask(t.Context(), "token", 0); err == nil {
		t.Error("the client showed no certificate")
	}
}

// An answer that is held back has its own time limit, and a question ends with
// its caller.
func TestTheTimeLimits(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	_, settings := platform(t, func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("token") == "held" {
			time.Sleep(700 * time.Millisecond)
			_, _ = io.WriteString(w, active)
			return
		}
		<-release
	})
	defer close(release)
	settings.Timeout = 500 * time.Millisecond
	c := client(t, settings)
	if _, err := c.Ask(t.Context(), "held", time.Second); err != nil {
		t.Errorf("an answer within the wait: %v", err)
	}
	// Long enough that a busy machine doesn't make it look like twice as long.
	settings.Timeout = 2 * time.Second
	patient, start := client(t, settings), time.Now()
	if _, err := patient.Ask(t.Context(), "never", 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("no answer: %v", err)
	}
	if took := time.Since(start); took < settings.Timeout || took >= 2*settings.Timeout {
		t.Errorf("no answer after %v", took)
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := c.Ask(ctx, "never", MaxWait); !errors.Is(err, context.Canceled) {
		t.Errorf("the caller is gone: %v", err)
	}
}

// A platform that accepts connections and says nothing keeps none of them.
func TestASilentPlatformKeepsNoConnection(t *testing.T) {
	t.Parallel()

	_, settings := platform(t, says(active))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ended := make(chan struct{})
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, connection)
				connection.Close()
				ended <- struct{}{}
			}()
		}
	}()
	settings.URL = "https://" + listener.Addr().String() + "/v1/executions:lookup"
	settings.Timeout = 300 * time.Millisecond
	c := client(t, settings)
	for range 3 {
		if _, err := c.Ask(t.Context(), "token", 0); err == nil {
			t.Error("an answer from nobody")
		}
	}
	for range 3 {
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Fatal("a connection stays open")
		}
	}
}

// The platform closes a kept connection when it is idle. The next question
// goes through all the same.
func TestAClosedConnectionCostsNoAnswer(t *testing.T) {
	t.Parallel()

	server, settings := platform(t, says(active))
	c := client(t, settings)
	for i := range 20 {
		if _, err := c.Ask(t.Context(), "token", 0); err != nil {
			t.Fatalf("question %d: %v", i, err)
		}
		server.CloseClientConnections()
	}
}

func TestNewNamesWhatIsWrong(t *testing.T) {
	t.Parallel()

	_, settings := platform(t, says(active))
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for want, change := range map[string]func(*Settings){
		"run_lookup.url must be an https address with a path":            func(s *Settings) { s.URL = "http://127.0.0.1/v1" },
		"load run_lookup.client_cert_file and client_key_file: ":         func(s *Settings) { s.ClientCertFile = empty },
		"load run_lookup.client_cert_file and client_key_file: open /no": func(s *Settings) { s.ClientKeyFile = "/no" },
		"read run_lookup.root_ca_file: open /no":                         func(s *Settings) { s.RootCAFile = "/no" },
		"run_lookup.root_ca_file holds no certificate":                   func(s *Settings) { s.RootCAFile = empty },
	} {
		wrong := settings
		change(&wrong)
		if _, err := New("mags", wrong); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("want %q: %v", want, err)
		}
	}
}

func TestCheckURL(t *testing.T) {
	t.Parallel()

	for address, right := range map[string]bool{
		"https://127.0.0.1:8445/v1/executions:lookup": true,
		"https://runs.example/lookup":                 true,
		"http://127.0.0.1:8445/v1/executions:lookup":  false,
		"https://127.0.0.1:8445":                      false,
		"https://127.0.0.1:8445/":                     false,
		"https:///v1/executions:lookup":               false,
		"https://:8445/v1/executions:lookup":          false,
		"https://user@127.0.0.1/v1":                   false,
		"https://127.0.0.1/v1?a=b":                    false,
		"https://127.0.0.1/v1?":                       false,
		"https://127.0.0.1/v1#a":                      false,
		"/v1/executions:lookup":                       false,
		"https://127.0.0.1:port/v1":                   false,
		"":                                            false,
	} {
		if err := CheckURL(address); (err == nil) != right {
			t.Errorf("%q: %v", address, err)
		}
	}
}

func TestCheckIdentity(t *testing.T) {
	t.Parallel()

	for identity, right := range map[string]bool{
		"eyJhbGciOiJSUzI1NiJ9.eyJhIjoxfQ.c2ln_-": true,
		"a+b/c~d==":                              true,
		strings.Repeat("a", 16384):               true,
		strings.Repeat("a", 16385):               false,
		"":                                       false,
		"=":                                      false,
		"a=b":                                    false,
		"a b":                                    false,
		"a\n":                                    false,
		"a,b":                                    false,
		"é":                                      false,
	} {
		if err := CheckIdentity(identity); (err == nil) != right {
			t.Errorf("%.40q: %v", identity, err)
		}
	}
}

func TestValidName(t *testing.T) {
	t.Parallel()

	for name, right := range map[string]bool{
		"a": true, "run-0123456789abcdef": true, "a--b": true, strings.Repeat("a", 63): true,
		"": false, "-a": false, "a-": false, "-": false, strings.Repeat("a", 64): false,
		"A": false, "a.b": false, "a/b": false, "a_b": false, "a\n": false, "é": false,
	} {
		if ValidName(name) != right {
			t.Errorf("%q", name)
		}
	}
}
