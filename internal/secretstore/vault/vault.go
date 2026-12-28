// Package vault is the secret store of the services on HashiCorp Vault, and
// the one package of this module that knows Vault's API for the services' own
// secrets. .docs/system_overview/secret_store.md, section 6, says what it
// expects to find in Vault.
package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"

	"execution-substrate/internal/observability"
	"execution-substrate/internal/secretstore"
)

// maxAnswerBytes bounds what is read of any answer. The longest one wanted
// holds a secret of secretstore.MaxSecretBytes, at most six bytes for each of
// its bytes as JSON text.
const maxAnswerBytes = 1 << 20

// maxTokenSeconds is the longest life of a token that the client takes from a
// login. It uses each token once, at once.
const maxTokenSeconds = 60

// Settings is what a Store needs to know. New checks all of it.
type Settings struct {
	// Service is the name that the log lines of the requests carry.
	Service string
	// BaseURL is Vault's https address without a path.
	BaseURL string
	// ServerName is the name Vault's certificate must carry.
	ServerName string
	// RootCAs holds the only CAs that may vouch for Vault.
	RootCAs *x509.CertPool
	// Certificate logs the service in.
	Certificate tls.Certificate
	// Role is the certificate role to log in as, and the service's folder.
	Role string
	// Timeout bounds one call, its login included.
	Timeout time.Duration
}

// Store implements secretstore.Store.
type Store struct {
	baseURL string
	role    string
	timeout time.Duration
	client  *http.Client
	// login is the certificate of the client's logins.
	login *x509.Certificate
}

var _ secretstore.Store = (*Store)(nil)

// ParseBaseURL returns the host and port of an address that Settings.BaseURL
// can be. The error goes on from the name of the setting.
func ParseBaseURL(address string) (string, error) {
	base, err := url.Parse(address)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		(base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return "", errors.New("must be an https URL with a host and without a user, path, query or fragment")
	}
	return base.Host, nil
}

// New returns a Store. It does not talk to Vault.
func New(settings Settings) (*Store, error) {
	host, err := ParseBaseURL(settings.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("the secret store's address %w", err)
	}
	if settings.ServerName == "" {
		return nil, errors.New("the secret store's server name is missing")
	}
	if settings.RootCAs == nil {
		return nil, errors.New("the secret store's CA certificates are missing")
	}
	if len(settings.Certificate.Certificate) == 0 || settings.Certificate.PrivateKey == nil {
		return nil, errors.New("the certificate for the login to the secret store is missing")
	}
	if err := secretstore.CheckName("the secret store role", settings.Role); err != nil {
		return nil, err
	}
	if settings.Timeout <= 0 {
		return nil, errors.New("the secret store's timeout must be greater than 0")
	}
	certificate := settings.Certificate
	login, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("the certificate for the login to the secret store cannot be read: %w", err)
	}
	return &Store{
		baseURL: "https://" + host,
		role:    settings.Role,
		timeout: settings.Timeout,
		login:   login,
		client: &http.Client{
			// A redirect is an answer like any other unexpected one: a
			// followed one would carry the token to where it points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			// Vault is not one of our services, so it gets no trace header.
			// No Proxy is set, so the environment's proxy is not used.
			Transport: observability.WrapRoundTripper(settings.Service, "secret-store", false, &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS13,
					RootCAs:    settings.RootCAs,
					ServerName: settings.ServerName,
					// Always offered: with Certificates, Go leaves out one
					// that the CA list a server sends does not name, and the
					// login would fail as if there were none.
					GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
						return &certificate, nil
					},
				},
				// A connection that is being made does not end with the call
				// that wanted it: net/http lets it go on for a later call.
				// Without these two limits, each call to a Vault that accepts
				// connections and says nothing would leave one open.
				DialContext:         (&net.Dialer{Timeout: settings.Timeout}).DialContext,
				TLSHandshakeTimeout: settings.Timeout,
				IdleConnTimeout:     90 * time.Second,
				MaxIdleConnsPerHost: 4,
				ReadBufferSize:      observability.ClientReadBufferBytes,
			}),
		},
	}, nil
}

// Read implements secretstore.Store.
func (s *Store) Read(ctx context.Context, name string) (string, error) {
	if err := secretstore.CheckName("the secret's name", name); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	operation := fmt.Sprintf("read secret %q of role %q", name, s.role)
	var answer struct {
		Data struct {
			Data struct {
				Value string `json:"value"`
			} `json:"data"`
		} `json:"data"`
	}
	status, err := s.callWithLogin(ctx, operation, http.MethodGet, "/v1/secrets/data/"+s.role+"/"+name, nil, &answer)
	if err != nil {
		return "", err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return "", fmt.Errorf("%w: Vault holds no secret %q for role %q; store it with the Vault setup", secretstore.ErrNotFound, name, s.role)
	default:
		return "", statusError(operation, status)
	}
	secret := answer.Data.Data.Value
	if err := secretstore.CheckSecret(name, secret); err != nil {
		return "", err
	}
	return secret, nil
}

var signaturePattern = regexp.MustCompile(`\Avault:v[1-9][0-9]*:([A-Za-z0-9+/]+={0,2})\z`)

// Sign implements secretstore.Store.
func (s *Store) Sign(ctx context.Context, key string, message []byte) ([]byte, error) {
	if err := secretstore.CheckName("the signing key's name", key); err != nil {
		return nil, err
	}
	if err := secretstore.CheckMessage(message); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	operation := fmt.Sprintf("sign with key %q as role %q", key, s.role)
	var answer struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	request := map[string]string{"input": base64.StdEncoding.EncodeToString(message)}
	status, err := s.callWithLogin(ctx, operation, http.MethodPost, "/v1/transit/sign/"+key, request, &answer)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusBadRequest:
		return nil, notEd25519Key(key)
	default:
		return nil, statusError(operation, status)
	}
	parts := signaturePattern.FindStringSubmatch(answer.Data.Signature)
	if parts == nil {
		return nil, unexpectedAnswer(operation)
	}
	signature, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, unexpectedAnswer(operation)
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, notEd25519Key(key)
	}
	return signature, nil
}

// tokenPattern is what an HTTP header can carry, and no Vault token is more.
var tokenPattern = regexp.MustCompile(`\A[\x21-\x7e]+\z`)

// notEd25519Key is the error for a key that is missing or of a type that
// makes other signatures or none.
func notEd25519Key(key string) error {
	return fmt.Errorf("Vault has no ed25519 key %q to sign with; make it with the Vault setup", key)
}

// callWithLogin logs in and makes one request with the token it got. The
// token is used for nothing else and not kept.
func (s *Store) callWithLogin(ctx context.Context, operation, method, path string, request, answer any) (int, error) {
	// Vault answers a certificate that has ended like a fault of its own.
	if now := time.Now(); now.Before(s.login.NotBefore) || now.After(s.login.NotAfter) {
		return 0, fmt.Errorf("%w: the login certificate for role %q is valid from %s to %s, and this host's clock says %s; set the clock right, or run the Vault setup again",
			secretstore.ErrRefused, s.role, s.login.NotBefore.UTC().Format(time.RFC3339), s.login.NotAfter.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	var login struct {
		Auth struct {
			ClientToken   string   `json:"client_token"`
			TokenType     string   `json:"token_type"`
			LeaseDuration int      `json:"lease_duration"`
			Policies      []string `json:"policies"`
		} `json:"auth"`
	}
	loginOperation := fmt.Sprintf("log in as role %q", s.role)
	status, err := s.call(ctx, loginOperation, http.MethodPost, "/v1/auth/cert/login", "", map[string]string{"name": s.role}, &login)
	if err != nil {
		return 0, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusForbidden:
		return 0, fmt.Errorf("%w: Vault does not accept the login certificate for role %q (HTTP %d); run the Vault setup again", secretstore.ErrRefused, s.role, status)
	default:
		return 0, statusError(loginOperation, status)
	}
	if !tokenPattern.MatchString(login.Auth.ClientToken) {
		return 0, unexpectedAnswer(loginOperation)
	}
	// Vault stores every token that is not a batch token until it ends, so
	// each call would leave one there.
	if login.Auth.TokenType != "batch" || login.Auth.LeaseDuration < 1 || login.Auth.LeaseDuration > maxTokenSeconds {
		return 0, fmt.Errorf("Vault's role %q does not give out batch tokens that live 1 to %d seconds; run the Vault setup again", s.role, maxTokenSeconds)
	}
	// Vault adds this policy to every token unless the role says not to. It
	// allows more than the service needs.
	if slices.Contains(login.Auth.Policies, "default") {
		return 0, fmt.Errorf("Vault's role %q gives out tokens with Vault's policy \"default\"; run the Vault setup again", s.role)
	}
	return s.call(ctx, operation, method, path, login.Auth.ClientToken, request, answer)
}

// call makes one request and returns the status of the answer. It decodes
// the body of a 200 into answer and drops every other body.
func (s *Store) call(ctx context.Context, operation, method, path, token string, request, answer any) (int, error) {
	var body io.Reader
	if request != nil {
		encoded, err := json.Marshal(request)
		if err != nil {
			return 0, fmt.Errorf("encode the request to %s: %w", operation, err)
		}
		body = bytes.NewReader(encoded)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, method, s.baseURL+path, body)
	if err != nil {
		return 0, fmt.Errorf("build the request to %s: %w", operation, err)
	}
	if request != nil {
		httpRequest.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		httpRequest.Header.Set("X-Vault-Token", token)
	}
	// Every request here can be sent twice without harm. An empty list says
	// that to net/http, which then sends it again on a new connection when
	// Vault closed the idle one, and is not sent itself.
	httpRequest.Header["Idempotency-Key"] = nil

	response, err := s.client.Do(httpRequest)
	if err != nil {
		return 0, s.transportError(ctx, operation, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err != nil {
		return 0, s.transportError(ctx, operation, err)
	}
	if response.StatusCode == http.StatusServiceUnavailable && isSealed(data) {
		return 0, fmt.Errorf("%w: Vault is sealed and cannot %s; unseal it", secretstore.ErrUnavailable, operation)
	}
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil
	}
	if len(data) > maxAnswerBytes || json.Unmarshal(data, answer) != nil {
		return 0, unexpectedAnswer(operation)
	}
	return http.StatusOK, nil
}

// isSealed reports whether the body of a 503 is the one of a sealed Vault.
func isSealed(body []byte) bool {
	var answer struct {
		Errors []string `json:"errors"`
	}
	return json.Unmarshal(body, &answer) == nil && len(answer.Errors) == 1 && answer.Errors[0] == "Vault is sealed"
}

// transportError is the error for a request that got no whole answer.
func (s *Store) transportError(ctx context.Context, operation string, err error) error {
	var limit interface{ Timeout() bool }
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return fmt.Errorf("the caller gave up while Vault at %s was asked to %s: %w", s.baseURL, operation, context.Canceled)
	case ctx.Err() != nil || errors.As(err, &limit) && limit.Timeout():
		return fmt.Errorf("%w: Vault at %s did not answer in time to %s; check the vault service: %w", secretstore.ErrUnavailable, s.baseURL, operation, context.DeadlineExceeded)
	}
	return fmt.Errorf("%w: cannot reach Vault at %s to %s; check the vault service: %s", secretstore.ErrUnavailable, s.baseURL, operation, connectionProblem(err))
}

// connectionProblem says in words of its own what err is. The text of an error
// of net/http, crypto/tls or crypto/x509 can repeat what the other side sent:
// parts of its answer with the token in them, or, before anything shows that
// it is Vault, names in its certificate with line ends in them. Only the text
// of a *net.OpError is passed on. It holds the address, and the words that
// the operating system or crypto/tls has for a fault.
func connectionProblem(err error) string {
	var (
		network     *net.OpError
		certificate *tls.CertificateVerificationError
		otherCA     x509.UnknownAuthorityError
		otherName   x509.HostnameError
		invalid     x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &network):
		return network.Error()
	case errors.As(err, &otherCA):
		return "its certificate is not from a configured CA"
	case errors.As(err, &otherName):
		return "its certificate is not for the configured server name"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "its certificate has ended or is not valid yet"
	case errors.As(err, &certificate):
		return "its certificate cannot be trusted"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection ended before the whole answer was there"
	default:
		return "what answers there does not speak HTTPS as Vault does"
	}
}

// statusError is the error for an answer that the operation has no own
// meaning for.
func statusError(operation string, status int) error {
	switch {
	case status == http.StatusForbidden:
		return fmt.Errorf("%w: Vault does not allow the service to %s; run the Vault setup again", secretstore.ErrRefused, operation)
	case status == http.StatusTooManyRequests || status >= http.StatusInternalServerError:
		return fmt.Errorf("%w: Vault failed to %s (HTTP %d); see Vault's log", secretstore.ErrUnavailable, operation, status)
	default:
		return fmt.Errorf("Vault gave an unexpected answer to the request to %s (HTTP %d); see Vault's log", operation, status)
	}
}

// unexpectedAnswer is the error for a 200 whose body is not what Vault
// answers. It does not repeat the body, which can hold a secret.
func unexpectedAnswer(operation string) error {
	return fmt.Errorf("the answer to the request to %s is not one Vault gives; check that the secret store's address is Vault's", operation)
}
