package vault_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/secretstoretest"
	"execution-substrate/internal/secretstore/vault"
)

// What every store has to do is tested in internal/secretstore/secretstoretest,
// against a real Vault too. The tests here are about what goes over the wire,
// and about answers that a working Vault does not give.

// server is a TLS server whose answers the test writes, and settings for a
// store that asks it.
type server struct {
	settings vault.Settings
	http     *httptest.Server

	mu       sync.Mutex
	requests []*http.Request
}

type serverOption func(*tls.Config)

func newServer(t *testing.T, handler http.HandlerFunc, options ...serverOption) *server {
	t.Helper()
	certificate, login := secretstoretest.NewServerCertificate(t), secretstoretest.NewLoginCertificate(t, "ags")
	s := &server{}
	s.http = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.Clone(context.WithoutCancel(r.Context())))
		s.mu.Unlock()
		handler(w, r)
	}))
	s.http.TLS = &tls.Config{Certificates: []tls.Certificate{pair(t, certificate)}, ClientAuth: tls.RequestClientCert}
	for _, option := range options {
		option(s.http.TLS)
	}
	s.http.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.http.StartTLS()
	t.Cleanup(s.http.Close)
	s.settings = vault.Settings{
		Service:     "ags",
		BaseURL:     s.http.URL,
		ServerName:  "127.0.0.1",
		RootCAs:     pool(certificate.CA),
		Certificate: pair(t, login),
		Role:        "ags",
		Timeout:     10 * time.Second,
	}
	return s
}

func pair(t *testing.T, certificate secretstoretest.Certificate) tls.Certificate {
	t.Helper()
	loaded, err := tls.X509KeyPair(certificate.Certificate, certificate.Key)
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

func pool(pem []byte) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	return pool
}

func (s *server) store(t *testing.T) *vault.Store {
	t.Helper()
	store, err := vault.New(s.settings)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func (s *server) seen() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.requests...)
}

const token = "hvb.the-token"

// answers returns a handler that lets every login in and gives status and
// body to every other request.
func answers(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		answer(w, status, body)
	}
}

func answer(w http.ResponseWriter, status int, body string) {
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func loginAnswer(token string) string {
	encoded, err := json.Marshal(map[string]any{"auth": map[string]string{"client_token": token}})
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

func signatureAnswer(signature string) string { return `{"data":{"signature":"` + signature + `"}}` }

var goodSignature = "vault:v1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 64))

func TestRequestsCarryTheTokenOnlyWhereItIsNeeded(t *testing.T) {
	t.Parallel()

	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/cert/login":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 1 || body["name"] != "ags" {
				t.Errorf("the login's body is %v, %v; want the role as name and nothing else", body, err)
			}
			answer(w, http.StatusOK, loginAnswer(token))
		case "/v1/transit/sign/signing-1":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 1 || body["input"] != "bWVzc2FnZQ==" {
				t.Errorf("the body of the request to sign is %v, %v; want the message as input and nothing else", body, err)
			}
			answer(w, http.StatusOK, signatureAnswer(goodSignature))
		default:
			answer(w, http.StatusOK, `{"data":{"data":{"value":"secret"}}}`)
		}
	})
	store := s.store(t)
	if signature, err := store.Sign(t.Context(), "signing-1", []byte("message")); err != nil || len(signature) != 64 {
		t.Fatalf("Sign = %x, %v", signature, err)
	}
	if secret, err := store.Read(t.Context(), "nomad-token"); err != nil || secret != "secret" {
		t.Fatalf("Read = %q, %v", secret, err)
	}

	want := []struct{ method, path, token string }{
		{http.MethodPost, "/v1/auth/cert/login", ""},
		{http.MethodPost, "/v1/transit/sign/signing-1", token},
		{http.MethodPost, "/v1/auth/cert/login", ""},
		{http.MethodGet, "/v1/services/data/ags/nomad-token", token},
	}
	seen := s.seen()
	if len(seen) != len(want) {
		t.Fatalf("the store made %d requests, want %d", len(seen), len(want))
	}
	for i, r := range seen {
		if r.Method != want[i].method || r.RequestURI != want[i].path || strings.Join(r.Header.Values("X-Vault-Token"), ",") != want[i].token {
			t.Errorf("request %d is %s %s with token %q, want %+v", i, r.Method, r.RequestURI, r.Header.Values("X-Vault-Token"), want[i])
		}
		for _, header := range []string{"Traceparent", "Idempotency-Key", "Authorization", "Cookie"} {
			if values, found := r.Header[header]; found {
				t.Errorf("request %d carries the header %s: %q", i, header, values)
			}
		}
		if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "ags" {
			t.Errorf("request %d came without the login certificate", i)
		}
	}
}

// Go leaves a certificate of tls.Config.Certificates out when the server
// names CAs and its own is not one of them. Vault then sees no certificate.
func TestLoginCertificateIsOfferedWhateverCAsTheServerNames(t *testing.T) {
	t.Parallel()

	s := newServer(t, answers(http.StatusOK, signatureAnswer(goodSignature)), func(config *tls.Config) {
		config.ClientCAs = pool(secretstoretest.NewLoginCertificate(t, "another").CA)
	})
	if _, err := s.store(t).Sign(t.Context(), "signing-1", []byte("message")); err != nil {
		t.Fatal(err)
	}
	for i, r := range s.seen() {
		if len(r.TLS.PeerCertificates) == 0 {
			t.Errorf("request %d came without the login certificate", i)
		}
	}
}

func TestARefusedNameOrMessageReachesNoServer(t *testing.T) {
	t.Parallel()

	s := newServer(t, answers(http.StatusOK, signatureAnswer(goodSignature)))
	store := s.store(t)
	for _, call := range []func() error{
		func() error { _, err := store.Read(t.Context(), "../es/nomad-token"); return err },
		func() error { _, err := store.Sign(t.Context(), "../../sys/seal", []byte("message")); return err },
		func() error { _, err := store.Sign(t.Context(), "signing-1", nil); return err },
		func() error {
			_, err := store.Sign(t.Context(), "signing-1", make([]byte, secretstore.MaxMessageBytes+1))
			return err
		},
	} {
		if err := call(); err == nil {
			t.Error("a call that breaks the rules succeeded")
		}
	}
	if seen := s.seen(); len(seen) != 0 {
		t.Errorf("the store asked the server %d times", len(seen))
	}
}

// leak stands in every answer of the tests below. No error may repeat it.
const leak = "hvs.LEAKED"

func TestFailuresSayWhatIsWrongAndRepeatNoAnswer(t *testing.T) {
	t.Parallel()

	const sealed = `{"errors":["Vault is sealed"]}`
	const words = `{"errors":["` + leak + `"]}`
	inData := func(value string) string { return `{"data":{"data":{"value":` + value + `}},"leak":"` + leak + `"}` }

	type test struct {
		name   string
		status int
		body   string
		kind   error
		want   string
	}
	loginTests := []test{
		{"sealed", 503, sealed, secretstore.ErrUnavailable, "secret store unavailable: Vault is sealed; unseal it"},
		{"another 503", 503, words, secretstore.ErrUnavailable, `secret store unavailable: Vault failed to log in as role "ags" (HTTP 503); see Vault's log`},
		{"a 503 with more words than sealed", 503, `{"errors":["Vault is sealed","` + leak + `"]}`, secretstore.ErrUnavailable, `secret store unavailable: Vault failed to log in as role "ags" (HTTP 503); see Vault's log`},
		{"bad request", 400, words, secretstore.ErrRefused, `secret store refused: Vault does not accept the login certificate for role "ags" (HTTP 400); run the Vault setup again`},
		{"forbidden", 403, words, secretstore.ErrRefused, `secret store refused: Vault does not accept the login certificate for role "ags" (HTTP 403); run the Vault setup again`},
		{"too many requests", 429, words, secretstore.ErrUnavailable, `secret store unavailable: Vault failed to log in as role "ags" (HTTP 429); see Vault's log`},
		{"server error", 500, words, secretstore.ErrUnavailable, `secret store unavailable: Vault failed to log in as role "ags" (HTTP 500); see Vault's log`},
		{"the words of a sealed Vault with another status", 500, sealed, secretstore.ErrUnavailable, `secret store unavailable: Vault failed to log in as role "ags" (HTTP 500); see Vault's log`},
		{"not found", 404, words, nil, `Vault gave an unexpected answer to the request to log in as role "ags" (HTTP 404); see Vault's log`},
		{"no content", 204, "", nil, `Vault gave an unexpected answer to the request to log in as role "ags" (HTTP 204); see Vault's log`},
		{"not JSON", 200, leak, nil, `the answer to the request to log in as role "ags" is not one Vault gives; check that the secret store's address is Vault's`},
		{"no token", 200, `{"auth":null,"leak":"` + leak + `"}`, nil, `the answer to the request to log in as role "ags" is not one Vault gives; check that the secret store's address is Vault's`},
		{"a token with a line end", 200, loginAnswer(leak + "\r\nX-Other: 1"), nil, `the answer to the request to log in as role "ags" is not one Vault gives; check that the secret store's address is Vault's`},
		{"a token with a space", 200, loginAnswer(leak + " "), nil, `the answer to the request to log in as role "ags" is not one Vault gives; check that the secret store's address is Vault's`},
	}
	readTests := []test{
		{"sealed", 503, sealed, secretstore.ErrUnavailable, "secret store unavailable: Vault is sealed; unseal it"},
		{"forbidden", 403, words, secretstore.ErrRefused, `secret store refused: Vault does not allow the service to read secret "token" of role "ags"; run the Vault setup again`},
		{"not found", 404, words, secretstore.ErrNotFound, `secret not found: Vault holds no secret "token" for role "ags"; store it with the Vault setup`},
		{"bad request", 400, words, nil, `Vault gave an unexpected answer to the request to read secret "token" of role "ags" (HTTP 400); see Vault's log`},
		{"server error", 502, words, secretstore.ErrUnavailable, `secret store unavailable: Vault failed to read secret "token" of role "ags" (HTTP 502); see Vault's log`},
		{"not JSON", 200, leak, nil, `the answer to the request to read secret "token" of role "ags" is not one Vault gives; check that the secret store's address is Vault's`},
		{"a number as the value", 200, inData(`1`), nil, `the answer to the request to read secret "token" of role "ags" is not one Vault gives; check that the secret store's address is Vault's`},
		{"an empty value", 200, inData(`""`), nil, `the secret "token" is 0 bytes, and a secret is 1 to 65536; store it again`},
		{"no value", 200, `{"data":{"data":{"password":"` + leak + `"}}}`, nil, `the secret "token" is 0 bytes, and a secret is 1 to 65536; store it again`},
		{"too long a value", 200, inData(`"` + leak + strings.Repeat("x", secretstore.MaxSecretBytes) + `"`), nil, `the secret "token" is 65546 bytes, and a secret is 1 to 65536; store it again`},
		{"too long an answer", 200, inData(`"x"`) + strings.Repeat(" ", 1<<20), nil, `the answer to the request to read secret "token" of role "ags" is not one Vault gives; check that the secret store's address is Vault's`},
	}
	signTests := []test{
		{"sealed", 503, sealed, secretstore.ErrUnavailable, "secret store unavailable: Vault is sealed; unseal it"},
		{"forbidden", 403, words, secretstore.ErrRefused, `secret store refused: Vault does not allow the service to sign with key "signing-1" as role "ags"; run the Vault setup again`},
		{"bad request", 400, words, nil, `Vault has no ed25519 key "signing-1" to sign with; make it with the Vault setup`},
		{"not found", 404, words, nil, `Vault gave an unexpected answer to the request to sign with key "signing-1" as role "ags" (HTTP 404); see Vault's log`},
		{"server error", 500, words, secretstore.ErrUnavailable, `secret store unavailable: Vault failed to sign with key "signing-1" as role "ags" (HTTP 500); see Vault's log`},
		{"another type of key", 200, signatureAnswer("vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, 70))), nil, `Vault has no ed25519 key "signing-1" to sign with; make it with the Vault setup`},
	}
	for name, signature := range map[string]string{
		"no signature":                 "",
		"no prefix":                    strings.TrimPrefix(goodSignature, "vault:v1:"),
		"version 0":                    strings.Replace(goodSignature, "v1", "v0", 1),
		"no version":                   strings.Replace(goodSignature, "v1", "v", 1),
		"text before it":               leak + goodSignature,
		"text after it":                goodSignature + leak,
		"a line end":                   goodSignature + `\n`,
		"base64 of the wrong length":   goodSignature + "A",
		"base64 with bits left over":   strings.TrimSuffix(goodSignature, "Bw==") + "Bx==" + "=",
		"base64 for use in an address": "vault:v1:" + strings.Repeat("-", 86) + "==",
	} {
		signTests = append(signTests, test{name, 200, signatureAnswer(signature), nil, `the answer to the request to sign with key "signing-1" as role "ags" is not one Vault gives; check that the secret store's address is Vault's`})
	}

	check := func(t *testing.T, test test, err error) {
		t.Helper()
		if err == nil || err.Error() != test.want {
			t.Errorf("error %v\nwant  %s", err, test.want)
		}
		for _, kind := range []error{secretstore.ErrUnavailable, secretstore.ErrRefused, secretstore.ErrNotFound} {
			if errors.Is(err, kind) != (kind == test.kind) {
				t.Errorf("error %v is of kind %q: %v", err, kind, errors.Is(err, kind))
			}
		}
		if err != nil && (strings.Contains(err.Error(), leak) || strings.Contains(err.Error(), token)) {
			t.Errorf("error %v repeats the answer", err)
		}
	}
	for _, test := range loginTests {
		t.Run("login/"+test.name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, func(w http.ResponseWriter, _ *http.Request) { answer(w, test.status, test.body) })
			signature, err := s.store(t).Sign(t.Context(), "signing-1", []byte("message"))
			check(t, test, err)
			if signature != nil || len(s.seen()) != 1 {
				t.Errorf("Sign returned %x after %d requests, want nothing after the login", signature, len(s.seen()))
			}
		})
	}
	for _, test := range readTests {
		t.Run("read/"+test.name, func(t *testing.T) {
			t.Parallel()
			secret, err := newServer(t, answers(test.status, test.body)).store(t).Read(t.Context(), "token")
			check(t, test, err)
			if secret != "" {
				t.Errorf("Read returned %q with its error", secret)
			}
		})
	}
	for _, test := range signTests {
		t.Run("sign/"+test.name, func(t *testing.T) {
			t.Parallel()
			signature, err := newServer(t, answers(test.status, test.body)).store(t).Sign(t.Context(), "signing-1", []byte("message"))
			check(t, test, err)
			if signature != nil {
				t.Errorf("Sign returned %x with its error", signature)
			}
		})
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	t.Parallel()

	for _, status := range []int{301, 302, 303, 307, 308} {
		s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/auth/cert/login":
				answer(w, http.StatusOK, loginAnswer(token))
			case "/v1/services/data/ags/token":
				http.Redirect(w, r, "/elsewhere", status)
			default:
				answer(w, http.StatusOK, `{"data":{"data":{"value":"secret"}}}`)
			}
		})
		secret, err := s.store(t).Read(t.Context(), "token")
		if want := fmt.Sprintf(`Vault gave an unexpected answer to the request to read secret "token" of role "ags" (HTTP %d); see Vault's log`, status); secret != "" || err == nil || err.Error() != want {
			t.Errorf("Read = %q, %v; want %s", secret, err, want)
		}
		if len(s.seen()) != 2 {
			t.Errorf("HTTP %d: the store made %d requests, want 2", status, len(s.seen()))
		}
	}
}

// After a restart of Vault, the store's idle connections are dead. The next
// call has to find that out by itself.
func TestACallOnAConnectionThatVaultClosedIsSentAgain(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	onConnection := map[string]int{}
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		onConnection[r.RemoteAddr]++
		third := onConnection[r.RemoteAddr] == 3
		mu.Unlock()
		if third {
			// The request arrived on a connection that worked twice, and the
			// connection ends without an answer.
			connection, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = connection.Close()
			return
		}
		answers(http.StatusOK, signatureAnswer(goodSignature))(w, r)
	})
	store := s.store(t)
	for call := range 4 {
		if _, err := store.Sign(t.Context(), "signing-1", []byte("message")); err != nil {
			t.Fatalf("call %d: %v", call, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(onConnection) < 3 {
		t.Fatalf("the calls used the connections %v; want at least two that ended", onConnection)
	}
}

func TestTheServerMustBeTheConfiguredStore(t *testing.T) {
	t.Parallel()

	answering := answers(http.StatusOK, signatureAnswer(goodSignature))
	for name, test := range map[string]struct {
		change func(*testing.T, *vault.Settings)
		option serverOption
	}{
		"a certificate from another CA": {change: func(t *testing.T, s *vault.Settings) {
			s.RootCAs = pool(secretstoretest.NewServerCertificate(t).CA)
		}},
		"a certificate with another name": {change: func(_ *testing.T, s *vault.Settings) {
			s.ServerName = "vault.internal"
		}},
		"TLS 1.2": {option: func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var options []serverOption
			if test.option != nil {
				options = append(options, test.option)
			}
			s := newServer(t, answering, options...)
			if test.change != nil {
				test.change(t, &s.settings)
			}
			_, err := s.store(t).Sign(t.Context(), "signing-1", []byte("message"))
			if !errors.Is(err, secretstore.ErrUnavailable) || !strings.HasPrefix(err.Error(), "secret store unavailable: cannot reach Vault at "+s.http.URL+` to log in as role "ags"; check the vault service: `) {
				t.Errorf("Sign: %v", err)
			}
			if strings.Count(err.Error(), s.http.URL) != 1 {
				t.Errorf("the error names the address more than once: %v", err)
			}
			if len(s.seen()) != 0 {
				t.Errorf("the server saw %d requests", len(s.seen()))
			}
		})
	}
}

func TestAnAnswerWithoutEndIsNotReadToItsEnd(t *testing.T) {
	t.Parallel()

	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		w.WriteHeader(http.StatusOK)
		for {
			if _, err := w.Write(bytes.Repeat([]byte(" "), 1<<16)); err != nil {
				return
			}
		}
	})
	const want = `the answer to the request to read secret "token" of role "ags" is not one Vault gives; check that the secret store's address is Vault's`
	if _, err := s.store(t).Read(t.Context(), "token"); err == nil || err.Error() != want {
		t.Errorf("Read: %v\nwant  %s", err, want)
	}
}

// One call has one time limit. A login that uses most of it leaves only the
// rest for the request after it.
func TestTheTimeoutCoversTheLoginAndTheRequest(t *testing.T) {
	t.Parallel()

	calls := map[string]func(*vault.Store) error{
		`read secret "token" of role "ags"`: func(store *vault.Store) error {
			_, err := store.Read(t.Context(), "token")
			return err
		},
		`sign with key "signing-1" as role "ags"`: func(store *vault.Store) error {
			_, err := store.Sign(t.Context(), "signing-1", []byte("message"))
			return err
		},
	}
	for operation, call := range calls {
		for _, loginHangs := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, login hangs: %v", operation, loginHangs), func(t *testing.T) {
				t.Parallel()
				release := make(chan struct{})
				s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/v1/auth/cert/login" && !loginHangs {
						time.Sleep(800 * time.Millisecond)
						answer(w, http.StatusOK, loginAnswer(token))
						return
					}
					<-release
				})
				defer close(release)
				s.settings.Timeout = time.Second
				hanging := operation
				if loginHangs {
					hanging = `log in as role "ags"`
				}
				started := time.Now()
				err := call(s.store(t))
				took := time.Since(started)
				want := "secret store unavailable: Vault at " + s.http.URL + " did not answer in time to " + hanging + "; check the vault service: context deadline exceeded"
				if !errors.Is(err, secretstore.ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) || err.Error() != want {
					t.Errorf("error %v\nwant  %s", err, want)
				}
				// Two limits, one for each request, would end after 1.8 s at
				// the earliest.
				if took >= 1800*time.Millisecond {
					t.Errorf("the call gave up after %v, want about 1s", took)
				}
			})
		}
	}
}

func TestNoProxyOfTheEnvironmentIsUsed(t *testing.T) {
	t.Parallel()

	if s := newServer(t, answers(http.StatusOK, "{}")); s.store(t).Transport().Proxy != nil {
		t.Error("the store's requests can go through a proxy")
	}
}

// Not parallel: it reads the log of the whole process.
func TestTheLogNamesTheRequestAndHoldsNoSecret(t *testing.T) {
	var lines bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&lines)
	defer log.SetOutput(previous)

	s := newServer(t, answers(http.StatusOK, `{"data":{"data":{"value":"`+leak+`"}}}`))
	if secret, err := s.store(t).Read(t.Context(), "nomad-token"); err != nil || secret != leak {
		t.Fatalf("Read = %q, %v", secret, err)
	}
	logged := lines.String()
	for _, want := range []string{
		`"route":"POST /v1/auth/cert/login","dependency":"secret-store","status":"success"`,
		`"route":"GET /v1/services/data/ags/nomad-token","dependency":"secret-store","status":"success"`,
		`"service":"ags"`,
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log lacks %s:\n%s", want, logged)
		}
	}
	for _, secret := range []string{leak, token} {
		if strings.Contains(logged, secret) {
			t.Errorf("the log holds %q:\n%s", secret, logged)
		}
	}
}

func TestNewRefusesIncompleteSettings(t *testing.T) {
	t.Parallel()

	s := newServer(t, answers(http.StatusOK, "{}"))
	if _, err := vault.New(s.settings); err != nil {
		t.Fatalf("the complete settings: %v", err)
	}
	for want, change := range map[string]func(*vault.Settings){
		"the secret store's address must be an https URL with a host and without a user, path, query or fragment": func(s *vault.Settings) { s.BaseURL = "http://127.0.0.1:8200" },
		"the secret store's server name is missing":                                                               func(s *vault.Settings) { s.ServerName = "" },
		"the secret store's CA certificates are missing":                                                          func(s *vault.Settings) { s.RootCAs = nil },
		"the certificate for the login to the secret store is missing":                                            func(s *vault.Settings) { s.Certificate.PrivateKey = nil },
		"the certificate for the login to the secret store is missing ":                                           func(s *vault.Settings) { s.Certificate.Certificate = nil },
		`the secret store role "../es" is not 1 to 63 lower-case letters`:                                         func(s *vault.Settings) { s.Role = "../es" },
		"the secret store's timeout must be greater than 0":                                                       func(s *vault.Settings) { s.Timeout = 0 },
		"the secret store's timeout must be greater than 0 ":                                                      func(s *vault.Settings) { s.Timeout = -1 },
	} {
		settings := s.settings
		change(&settings)
		if store, err := vault.New(settings); store != nil || err == nil || !strings.HasPrefix(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("New = %v, %v; want %s", store, err, want)
		}
	}
}

func TestParseBaseURL(t *testing.T) {
	t.Parallel()

	for address, want := range map[string]string{
		"https://127.0.0.1:8200":  "127.0.0.1:8200",
		"https://127.0.0.1:8200/": "127.0.0.1:8200",
		"https://vault.internal":  "vault.internal",
		"https://[::1]:8200":      "[::1]:8200",
	} {
		if host, err := vault.ParseBaseURL(address); err != nil || host != want {
			t.Errorf("%s: %q, %v; want %q", address, host, err, want)
		}
	}
	for _, address := range []string{
		"", "127.0.0.1:8200", "http://127.0.0.1:8200", "https://", "https://:8200", "https:127.0.0.1", "https://user@127.0.0.1", "https://user:word@127.0.0.1",
		"https://127.0.0.1/v1", "https://127.0.0.1//", "https://127.0.0.1?", "https://127.0.0.1?a=b", "https://127.0.0.1#a", "https://127.0.0.1:port", " https://127.0.0.1", "unix:///run/vault.sock",
	} {
		host, err := vault.ParseBaseURL(address)
		if host != "" || err == nil || err.Error() != "must be an https URL with a host and without a user, path, query or fragment" {
			t.Errorf("%q: %q, %v; want the refusal", address, host, err)
		}
	}
}
