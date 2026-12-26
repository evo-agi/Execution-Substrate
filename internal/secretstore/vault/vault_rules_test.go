package vault_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"execution-substrate/internal/secretstore"
)

func SecretStoreRulesCheckErrorText(t *testing.T, err error, leaks ...string) string {
	t.Helper()
	if err == nil {
		t.Fatal("expected a refusal")
	}
	text := fmt.Sprintf("%+v", err)
	if strings.ContainsAny(text, "\r\n") {
		t.Errorf("the refusal is not one line: %q", text)
	}
	for _, leak := range leaks {
		if leak != "" && strings.Contains(text, leak) {
			t.Errorf("the refusal repeats the secret or token %q: %q", leak, text)
		}
	}
	return text
}

func SecretStoreRulesLogAndCheckPlain(t *testing.T, err error, leaks ...string) {
	t.Helper()
	text := SecretStoreRulesCheckErrorText(t, err, leaks...)
	t.Logf("refusal: %s", text)
	for _, kind := range []error{secretstore.ErrUnavailable, secretstore.ErrRefused, secretstore.ErrNotFound} {
		if errors.Is(err, kind) {
			t.Errorf("the refusal %v is of kind %q, want none of the three", err, kind)
		}
	}
}

func SecretStoreRulesLogAndCheckKind(t *testing.T, err, want error, leaks ...string) {
	t.Helper()
	text := SecretStoreRulesCheckErrorText(t, err, leaks...)
	t.Logf("refusal of kind %q: %s", want, text)
	for _, kind := range []error{secretstore.ErrUnavailable, secretstore.ErrRefused, secretstore.ErrNotFound} {
		if errors.Is(err, kind) != (kind == want) {
			t.Errorf("error %v is of kind %q: %v, want kind %q", err, kind, errors.Is(err, kind), want)
		}
	}
}

func SecretStoreRulesSignWithAnswer(t *testing.T, body string) ([]byte, error) {
	t.Helper()
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		answer(w, http.StatusOK, body)
	})
	signature, err := s.store(t).Sign(t.Context(), "signing-1", []byte("message"))
	if len(s.seen()) != 2 {
		t.Errorf("the store made %d requests, want the login and the sign", len(s.seen()))
	}
	return signature, err
}

func TestSecretStoreRulesAnswerAtTheLargestSizeIsRead(t *testing.T) {
	t.Parallel()

	const secret = "made-up-secret-at-the-answer-bound"
	const bound = 1 << 20
	raw := `{"data":{"data":{"value":"` + secret + `"}}}`
	raw += strings.Repeat(" ", bound-len(raw))
	if len(raw) != bound {
		t.Fatalf("the answer body is %d bytes, want %d", len(raw), bound)
	}
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		answer(w, http.StatusOK, raw)
	})
	got, err := s.store(t).Read(t.Context(), "token")
	if err != nil {
		t.Fatalf("Read of a %d-byte answer: %v", len(raw), err)
	}
	if got != secret {
		t.Errorf("Read = %q, want %q", got, secret)
	}
	if len(s.seen()) != 2 {
		t.Errorf("the store made %d requests, want the login and the read", len(s.seen()))
	}
}

func TestSecretStoreRulesMalformedSignatureBodyIsAnUnexpectedAnswer(t *testing.T) {
	t.Parallel()

	const secret = "made-up-secret-in-signature-answer"
	wrongLength := `{"data":{"signature":"vault:v1:` + base64.StdEncoding.EncodeToString(make([]byte, 70)) + `"},"leak":"` + secret + `"}`
	wrongSignature, wrongErr := SecretStoreRulesSignWithAnswer(t, wrongLength)
	if wrongSignature != nil {
		t.Errorf("Sign returned %x for a 70-byte signature", wrongSignature)
	}
	SecretStoreRulesLogAndCheckPlain(t, wrongErr, secret, token)
	for name, signature := range map[string]string{
		"SecretStoreRulesEmptySignature": "vault:v1:",
		"SecretStoreRulesBadBase64":      "vault:v1:A",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			body := `{"data":{"signature":"` + signature + `"},"leak":"` + secret + `"}`
			got, err := SecretStoreRulesSignWithAnswer(t, body)
			if got != nil {
				t.Errorf("Sign returned %x for the signature answer %q", got, signature)
			}
			text := SecretStoreRulesCheckErrorText(t, err, secret, token)
			t.Logf("refusal for %s: %s", name, text)
			if text == SecretStoreRulesCheckErrorText(t, wrongErr, secret, token) {
				t.Errorf("the malformed answer %q is reported as a missing ed25519 key", signature)
			}
		})
	}
}

func TestSecretStoreRulesShortSignatureIsRefused(t *testing.T) {
	t.Parallel()

	const secret = "made-up-secret-short-signature"
	signature := "vault:v1:" + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize-1))
	body := `{"data":{"signature":"` + signature + `"},"leak":"` + secret + `"}`
	got, err := SecretStoreRulesSignWithAnswer(t, body)
	if got != nil {
		t.Errorf("Sign returned %x for a 63-byte signature", got)
	}
	SecretStoreRulesLogAndCheckPlain(t, err, secret, token)
}

func TestSecretStoreRulesTokenWithDeleteCharacterIsRefused(t *testing.T) {
	t.Parallel()

	const secretToken = "hvb.made-up-token-with-delete"
	badToken := secretToken + "\x7f"
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(badToken))
			return
		}
		answer(w, http.StatusOK, signatureAnswer(goodSignature))
	})
	signature, err := s.store(t).Sign(t.Context(), "signing-1", []byte("message"))
	if signature != nil {
		t.Errorf("Sign returned %x for a token with a delete character", signature)
	}
	if len(s.seen()) != 1 {
		t.Errorf("the store made %d requests, want only the login", len(s.seen()))
	}
	SecretStoreRulesLogAndCheckPlain(t, err, secretToken, badToken)
}

func TestSecretStoreRulesNegativeTokenLifeIsRefused(t *testing.T) {
	t.Parallel()

	const secretToken = "hvb.made-up-negative-lease-token"
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswerOfKind(secretToken, "batch", -1))
			return
		}
		answer(w, http.StatusOK, signatureAnswer(goodSignature))
	})
	signature, err := s.store(t).Sign(t.Context(), "signing-1", []byte("message"))
	if signature != nil {
		t.Errorf("Sign returned %x for a negative token life", signature)
	}
	if len(s.seen()) != 1 {
		t.Errorf("the store made %d requests, want only the login", len(s.seen()))
	}
	SecretStoreRulesLogAndCheckPlain(t, err, secretToken)
}

func TestSecretStoreRulesReadSendsNoRequestBody(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var body []byte
	var bodyErr error
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		data, err := io.ReadAll(r.Body)
		mu.Lock()
		body = data
		bodyErr = err
		mu.Unlock()
		answer(w, http.StatusOK, `{"data":{"data":{"value":"secret"}}}`)
	})
	secret, err := s.store(t).Read(t.Context(), "token")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if secret != "secret" {
		t.Errorf("Read = %q, want %q", secret, "secret")
	}
	if len(s.seen()) != 2 {
		t.Errorf("the store made %d requests, want the login and the read", len(s.seen()))
	}
	mu.Lock()
	defer mu.Unlock()
	if bodyErr != nil {
		t.Fatalf("reading the read request body: %v", bodyErr)
	}
	if len(body) != 0 {
		t.Errorf("the read request carried the body %q, want none", body)
	}
}

func TestSecretStoreRulesReadRequestCarriesNoContentType(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var values []string
	var found bool
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		header, ok := r.Header["Content-Type"]
		mu.Lock()
		values = append([]string(nil), header...)
		found = ok
		mu.Unlock()
		answer(w, http.StatusOK, `{"data":{"data":{"value":"secret"}}}`)
	})
	secret, err := s.store(t).Read(t.Context(), "token")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if secret != "secret" {
		t.Errorf("Read = %q, want %q", secret, "secret")
	}
	if len(s.seen()) != 2 {
		t.Errorf("the store made %d requests, want the login and the read", len(s.seen()))
	}
	mu.Lock()
	defer mu.Unlock()
	if found {
		t.Errorf("the read request carried Content-Type %q, want no content type", values)
	}
}

func TestSecretStoreRulesJSONRequestsCarryTheirRawBodyAndContentType(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	contentTypes := map[string]string{}
	bodies := map[string]string{}
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading the body of %s: %v", r.URL.Path, err)
			return
		}
		mu.Lock()
		contentTypes[r.URL.Path] = r.Header.Get("Content-Type")
		bodies[r.URL.Path] = string(data)
		mu.Unlock()
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		answer(w, http.StatusOK, signatureAnswer(goodSignature))
	})
	_, err := s.store(t).Sign(t.Context(), "signing-1", []byte("message"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	wantBodies := map[string]string{
		"/v1/auth/cert/login":        `{"name":"ags"}`,
		"/v1/transit/sign/signing-1": `{"input":"bWVzc2FnZQ=="}`,
	}
	for _, path := range []string{"/v1/auth/cert/login", "/v1/transit/sign/signing-1"} {
		if got := contentTypes[path]; got != "application/json" {
			t.Errorf("%s carried Content-Type %q, want application/json", path, got)
		}
		if got := bodies[path]; got != wantBodies[path] {
			t.Errorf("%s carried the raw body %q, want %q", path, got, wantBodies[path])
		}
	}
}

func TestSecretStoreRulesLoginCarriesNoTokenHeader(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var loginValues []string
	var loginFound bool
	var signToken string
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.URL.Path == "/v1/auth/cert/login" {
			values, found := r.Header["X-Vault-Token"]
			loginValues = append([]string(nil), values...)
			loginFound = found
		} else {
			signToken = r.Header.Get("X-Vault-Token")
		}
		mu.Unlock()
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		answer(w, http.StatusOK, signatureAnswer(goodSignature))
	})
	_, err := s.store(t).Sign(t.Context(), "signing-1", []byte("message"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(s.seen()) != 2 {
		t.Errorf("the store made %d requests, want the login and the sign", len(s.seen()))
	}
	mu.Lock()
	defer mu.Unlock()
	if loginFound {
		t.Errorf("the login request carried X-Vault-Token %q, want no header", loginValues)
	}
	if signToken != token {
		t.Errorf("the sign request carried token %q, want %q", signToken, token)
	}
}

func TestSecretStoreRulesHTTP201IsNotSuccess(t *testing.T) {
	t.Parallel()

	const secret = "made-up-secret-in-201-answer"
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		answer(w, http.StatusCreated, `{"data":{"data":{"value":"`+secret+`"}}}`)
	})
	got, err := s.store(t).Read(t.Context(), "token")
	if got != "" {
		t.Errorf("Read returned %q with HTTP 201", got)
	}
	if len(s.seen()) != 2 {
		t.Errorf("the store made %d requests, want the login and the read", len(s.seen()))
	}
	SecretStoreRulesLogAndCheckPlain(t, err, secret, token)
}

func TestSecretStoreRulesTransportClosesIdleConnections(t *testing.T) {
	t.Parallel()

	s := newServer(t, answers(http.StatusOK, "{}"))
	store := s.store(t)
	if got := store.Transport().IdleConnTimeout; got != 90*time.Second {
		t.Errorf("the transport's idle connection timeout is %v, want 90s", got)
	}
}

func TestSecretStoreRulesTransportKeepsAtMostFourIdleConnectionsPerHost(t *testing.T) {
	t.Parallel()

	s := newServer(t, answers(http.StatusOK, "{}"))
	store := s.store(t)
	if got := store.Transport().MaxIdleConnsPerHost; got != 4 {
		t.Errorf("the transport's idle connection limit per host is %d, want 4", got)
	}
}

func TestSecretStoreRulesOversizedAnswerReleasesTheConnection(t *testing.T) {
	t.Parallel()

	const secret = "made-up-secret-in-an-oversized-answer"
	const bound = 1 << 20
	raw := `{"data":{"data":{"value":"` + secret + `"}}}`
	raw += strings.Repeat(" ", bound+1-len(raw))
	closed := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		defer close(closed)
		w.WriteHeader(http.StatusOK)
		_, err := io.WriteString(w, raw)
		if err != nil {
			t.Errorf("writing the oversized answer: %v", err)
			return
		}
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	got, err := s.store(t).Read(t.Context(), "token")
	if got != "" {
		t.Errorf("Read returned %q with an oversized answer", got)
	}
	if len(s.seen()) != 2 {
		t.Errorf("the store made %d requests, want the login and the read", len(s.seen()))
	}
	SecretStoreRulesLogAndCheckPlain(t, err, secret, token)
	select {
	case <-closed:
	case <-time.After(20 * time.Second):
		t.Error("the read kept the connection open after it refused the answer")
	}
}

func TestSecretStoreRulesDialFollowsTheConfiguredTimeout(t *testing.T) {
	t.Parallel()

	s := newServer(t, answers(http.StatusOK, "{}"))
	s.settings.Timeout = 200 * time.Millisecond
	dial, address := s.store(t).Transport().DialContext, fullListener(t)
	started := time.Now()
	ended := make(chan error, 1)
	go func() {
		connection, err := dial(context.Background(), "tcp", address)
		if err == nil {
			if closeErr := connection.Close(); closeErr != nil {
				t.Errorf("closing the connection: %v", closeErr)
			}
		}
		ended <- err
	}()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("dialing the full listener succeeded")
		}
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Errorf("dialing the full listener ended with %v, want a time limit", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("dialing the full listener ended with %v, want the configured time limit", err)
		}
		if took := time.Since(started); took > 20*time.Second {
			t.Errorf("dialing the full listener took %v with a timeout of %v", took, s.settings.Timeout)
		}
		SecretStoreRulesLogAndCheckPlain(t, err, "made-up-secret", "hvb.made-up-token")
	case <-time.After(20 * time.Second):
		t.Error("dialing the full listener still waits after 20s with a timeout of 200ms")
	}
}

func TestSecretStoreRulesReadStopsAtTheConfiguredTimeout(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	defer close(release)
	s := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/cert/login" {
			answer(w, http.StatusOK, loginAnswer(token))
			return
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	s.settings.Timeout = 300 * time.Millisecond
	store := s.store(t)
	ended := make(chan error, 1)
	go func() {
		_, err := store.Read(t.Context(), "token")
		ended <- err
	}()
	select {
	case err := <-ended:
		SecretStoreRulesLogAndCheckKind(t, err, secretstore.ErrUnavailable, "made-up-secret", "hvb.made-up-token")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Read: %v, want a time limit", err)
		}
	case <-time.After(20 * time.Second):
		t.Error("Read still waits after 20s with a timeout of 300ms")
	}
	if len(s.seen()) != 2 {
		t.Errorf("the store made %d requests, want the login and the read", len(s.seen()))
	}
}
