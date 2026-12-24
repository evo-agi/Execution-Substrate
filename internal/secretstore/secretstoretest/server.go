package secretstoretest

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/storeconfig"
)

// Server stands in for a Vault server that is set up for one service. It
// answers the requests that internal/secretstore/vault makes the way Vault
// does, from a Memory. A test of a service writes Config into the service's
// configuration file, and so runs the service's own way to its store.
type Server struct {
	// Memory holds what the service may read and sign with.
	Memory *Memory

	server   *httptest.Server
	role     string
	loginCAs *x509.CertPool
	config   storeconfig.Config

	mu     sync.Mutex
	tokens map[string]bool
}

// NewServer starts a Server for the service that logs in as role. It stops
// with the test.
func NewServer(t testing.TB, role string) *Server {
	t.Helper()
	if err := secretstore.CheckName("the role", role); err != nil {
		t.Fatal(err)
	}
	serverCertificate, login := NewServerCertificate(t), NewLoginCertificate(t, role)
	pair, err := tls.X509KeyPair(serverCertificate.Certificate, serverCertificate.Key)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Memory: NewMemory(), role: role, loginCAs: x509.NewCertPool(), tokens: map[string]bool{}}
	s.loginCAs.AppendCertsFromPEM(login.CA)

	s.server = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	// Vault asks every client for a certificate, and checks it at the login.
	s.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequestClientCert}
	// A client that refuses the server is part of some tests.
	s.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.server.StartTLS()
	t.Cleanup(s.server.Close)
	s.config = WriteConfig(t, s.server.URL, role, serverCertificate, login)
	return s
}

// Config returns the group secret_store of a service that uses the server.
func (s *Server) Config() storeconfig.Config { return s.config }

// WriteConfig writes the certificates into files of the test and returns the
// group secret_store that names them.
func WriteConfig(t testing.TB, baseURL, role string, server, login Certificate) storeconfig.Config {
	t.Helper()
	folder := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return storeconfig.Config{
		Type:           "vault",
		BaseURL:        baseURL,
		ServerName:     "127.0.0.1",
		RootCAFile:     write("vault-ca.pem", server.CA),
		ClientCertFile: write("login.pem", login.Certificate),
		ClientKeyFile:  write("login-key.pem", login.Key),
		Role:           role,
		TimeoutSeconds: 10,
	}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if !s.Memory.available() {
		answerErrors(w, http.StatusServiceUnavailable, "Vault is sealed")
		return
	}
	path, found := strings.CutPrefix(r.URL.Path, "/v1/")
	if !found {
		answerErrors(w, http.StatusNotFound)
		return
	}
	if path == "auth/cert/login" {
		s.login(w, r)
		return
	}
	if !s.useToken(r.Header.Get("X-Vault-Token")) {
		answerErrors(w, http.StatusForbidden, "permission denied")
		return
	}
	if key, found := strings.CutPrefix(path, "transit/sign/"); found && r.Method == http.MethodPost {
		s.sign(w, r, key)
		return
	}
	if name, found := strings.CutPrefix(path, "services/data/"+s.role+"/"); found && r.Method == http.MethodGet {
		s.read(w, r, name)
		return
	}
	answerErrors(w, http.StatusForbidden, "permission denied")
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Name string `json:"name"`
	}
	if !decodeRequest(w, r, &request) {
		return
	}
	if len(r.TLS.PeerCertificates) == 0 || request.Name != s.role {
		answerErrors(w, http.StatusBadRequest, "invalid certificate or no client certificate supplied")
		return
	}
	if _, err := r.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: s.loginCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		answerErrors(w, http.StatusBadRequest, "failed to match all constraints for this login certificate")
		return
	}
	token := "hvb." + rand.Text()
	s.mu.Lock()
	s.tokens[token] = true
	s.mu.Unlock()
	answerJSON(w, http.StatusOK, map[string]any{"auth": map[string]any{"client_token": token, "token_type": "batch", "lease_duration": 60}})
}

// useToken takes back the token. Vault's lives a minute; here a client that
// uses one twice fails its test, because the contract says it does not.
func (s *Server) useToken(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	known := s.tokens[token]
	delete(s.tokens, token)
	return known
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request, key string) {
	var request struct {
		Input string `json:"input"`
	}
	if !decodeRequest(w, r, &request) {
		return
	}
	message, err := base64.StdEncoding.DecodeString(request.Input)
	if err != nil {
		answerErrors(w, http.StatusBadRequest, "unable to decode input as base64")
		return
	}
	signature, err := s.Memory.Sign(r.Context(), key, message)
	if err != nil {
		answerError(w, err)
		return
	}
	answerJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"key_version": 1,
		"signature":   "vault:v1:" + base64.StdEncoding.EncodeToString(signature),
	}})
}

func (s *Server) read(w http.ResponseWriter, r *http.Request, name string) {
	secret, err := s.Memory.Read(r.Context(), name)
	if err != nil {
		answerError(w, err)
		return
	}
	answerJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"data":     map[string]string{"value": secret},
		"metadata": map[string]any{"version": 1, "destroyed": false},
	}})
}

// answerError answers what Vault does for an error of the Memory.
func answerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, secretstore.ErrNotFound):
		answerErrors(w, http.StatusNotFound)
	case errors.Is(err, secretstore.ErrRefused):
		answerErrors(w, http.StatusForbidden, "1 error occurred:\n\t* permission denied\n\n")
	case errors.Is(err, secretstore.ErrUnavailable) || errors.Is(err, context.Canceled):
		answerErrors(w, http.StatusServiceUnavailable, "Vault is sealed")
	default:
		answerErrors(w, http.StatusBadRequest, "invalid request")
	}
}

func decodeRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(target); err != nil {
		answerErrors(w, http.StatusBadRequest, "failed to parse JSON input")
		return false
	}
	return true
}

func answerErrors(w http.ResponseWriter, status int, messages ...string) {
	if messages == nil {
		messages = []string{}
	}
	answerJSON(w, status, map[string]any{"errors": messages})
}

func answerJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
