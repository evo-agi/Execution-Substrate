package secretstoretest

import (
	"context"
	"crypto/rand"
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
	"os"
	"path/filepath"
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

	server *httptest.Server
	role   string
	config storeconfig.Config

	mu         sync.Mutex
	tokens     map[string]bool
	silent     bool
	repeats    bool
	signatures int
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
	s := &Server{Memory: NewMemory(), role: role, tokens: map[string]bool{}}
	loginCAs := x509.NewCertPool()
	loginCAs.AppendCertsFromPEM(login.CA)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/auth/cert/login", s.login)
	mux.HandleFunc("POST /v1/transit/sign/{key}", s.withToken(s.sign))
	mux.HandleFunc("GET /v1/secrets/data/"+role+"/{name}", s.withToken(s.repeat(s.read)))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		answerErrors(w, http.StatusForbidden, "permission denied")
	})
	s.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.isSilent() {
			// Until the client gives up, and then nobody reads an answer.
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return
		}
		if !s.Memory.available() {
			answerErrors(w, http.StatusServiceUnavailable, "Vault is sealed")
			return
		}
		mux.ServeHTTP(w, r)
	}))
	// Vault lets every client connect and answers a login with a certificate
	// it does not know with 400. This server does not let one connect without
	// the right certificate, so it reads no certificate itself.
	s.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: loginCAs}
	// A client that refuses the server is part of some tests.
	s.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.server.StartTLS()
	t.Cleanup(s.server.Close)
	s.config = WriteConfig(t, s.server.URL, role, serverCertificate, login)
	return s
}

// Config returns the group secret_store of a service that uses the server.
func (s *Server) Config() storeconfig.Config { return s.config }

// SetSilent makes the server take every request and answer none, as a Vault
// that is stopped in the middle of its work does.
func (s *Server) SetSilent() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.silent = true
}

func (s *Server) isSilent() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.silent
}

// SetRepeats makes the server send each answer with a secret once more after
// it, which nobody asked for.
func (s *Server) SetRepeats() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repeats = true
}

func (s *Server) repeat(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		repeats := s.repeats
		s.mu.Unlock()
		if !repeats {
			next(w, r)
			return
		}
		kept := httptest.NewRecorder()
		next(kept, r)
		answer := fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", kept.Code, kept.Body.Len(), kept.Body)
		connection, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		defer connection.Close()
		for range 2 {
			_, _ = io.WriteString(connection, answer)
		}
	}
}

// Signatures returns how many signatures the server was asked for.
func (s *Server) Signatures() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signatures
}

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

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Name string `json:"name"`
	}
	if !decodeRequest(w, r, &request) {
		return
	}
	if request.Name != s.role {
		answerErrors(w, http.StatusBadRequest, "invalid certificate or no client certificate supplied")
		return
	}
	token := "hvb." + rand.Text()
	s.mu.Lock()
	s.tokens[token] = true
	s.mu.Unlock()
	answerJSON(w, http.StatusOK, map[string]any{"auth": map[string]any{"client_token": token, "token_type": "batch", "lease_duration": 60, "policies": []string{s.role}}})
}

// withToken lets a request through that brings a token from a login, and
// takes the token back. Vault's lives a minute; here a client that uses one
// twice fails its test, because the contract says it does not.
func (s *Server) withToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Vault-Token")
		s.mu.Lock()
		known := s.tokens[token]
		delete(s.tokens, token)
		s.mu.Unlock()
		if !known {
			answerErrors(w, http.StatusForbidden, "permission denied")
			return
		}
		next(w, r)
	}
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.signatures++
	s.mu.Unlock()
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
	signature, err := s.Memory.Sign(r.Context(), r.PathValue("key"), message)
	if err != nil {
		answerError(w, err)
		return
	}
	answerJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"key_version": 1,
		"signature":   "vault:v1:" + base64.StdEncoding.EncodeToString(signature),
	}})
}

func (s *Server) read(w http.ResponseWriter, r *http.Request) {
	secret, err := s.Memory.Read(r.Context(), r.PathValue("name"))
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
