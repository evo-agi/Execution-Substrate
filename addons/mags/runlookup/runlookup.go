// Package runlookup asks the platform that runs the agents about one run: the
// call of .docs/system_overview/addons.md, section 6. It knows the call and no
// product.
package runlookup

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"execution-substrate/internal/observability"
)

const (
	// MaxIdentityBytes is the longest run identity.
	MaxIdentityBytes = 16 << 10
	// MaxWait is the longest that the platform holds an answer back.
	MaxWait = 15 * time.Second
	// TimeLayout is the form of every time in the call.
	TimeLayout = "2006-01-02T15:04:05Z"

	maxAnswerBytes       = 64 << 10
	maxAnswerHeaderBytes = 64 << 10
	idleTimeout          = 90 * time.Second
	// maxIdle is how many connections wait for the next question.
	maxIdle = 16
)

// identityPattern is what a signed value looks like in a header, whoever
// signed it: the characters of a bearer token (RFC 6750, section 2.1).
var identityPattern = regexp.MustCompile(`\A[A-Za-z0-9._~+/-]+=*\z`)

// CheckIdentity refuses a value that cannot be a run identity, so that nobody
// is asked about it.
func CheckIdentity(value string) error {
	if len(value) > MaxIdentityBytes {
		return fmt.Errorf("it is longer than %d bytes", MaxIdentityBytes)
	}
	if !identityPattern.MatchString(value) {
		return errors.New("it has a character that no signed identity has")
	}
	return nil
}

// namePattern is the form of a run ID and of a scope. A run ID becomes the name
// of a file.
var namePattern = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z`)

// ValidName reports whether name can be a run ID or a scope: 1 to 63 lower-case
// letters, digits and hyphens, with no hyphen at either end.
func ValidName(name string) bool { return namePattern.MatchString(name) }

// Answer is what the platform says about a run. The other fields are empty
// unless the run is active.
type Answer struct {
	Active    bool
	RunID     string
	Scope     string
	ExpiresAt time.Time
}

// Settings say where to ask, and how each side shows who it is.
type Settings struct {
	URL            string
	ServerName     string // on the certificate of the platform
	ClientCertFile string
	ClientKeyFile  string
	RootCAFile     string
	Timeout        time.Duration // of an answer that is not held back
}

// Client asks questions. Its methods can be called from several goroutines at
// once.
type Client struct {
	url       string
	timeout   time.Duration
	transport http.RoundTripper
}

// CheckURL refuses an address that is not an https URL with a path and nothing
// more.
func CheckURL(address string) error {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || strings.ContainsAny(address, "?#") || parsed.Path == "" || parsed.Path == "/" {
		return errors.New(`must be an https address with a path, such as "https://127.0.0.1:8445/v1/executions:lookup"`)
	}
	return nil
}

// New reads the files that the settings name. It asks nothing yet. service is
// the name that its log lines carry.
func New(service string, settings Settings) (*Client, error) {
	if err := CheckURL(settings.URL); err != nil {
		return nil, fmt.Errorf("run_lookup.url %w", err)
	}
	certificate, err := tls.LoadX509KeyPair(settings.ClientCertFile, settings.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load run_lookup.client_cert_file and client_key_file: %w", err)
	}
	rootPEM, err := os.ReadFile(settings.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("read run_lookup.root_ca_file: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("run_lookup.root_ca_file holds no certificate")
	}
	return &Client{
		url: settings.URL, timeout: settings.Timeout,
		// Without an http.Client, a redirect is an answer like any other
		// unexpected one, and is not followed.
		transport: observability.WrapRoundTripper(service, "run-lookup", true, &http.Transport{
			Proxy: nil,
			// net/http goes on making a connection after its request has
			// ended, so each step has a limit of its own.
			DialContext:            (&net.Dialer{Timeout: settings.Timeout}).DialContext,
			TLSHandshakeTimeout:    settings.Timeout,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: settings.ServerName, Certificates: []tls.Certificate{certificate}},
			MaxIdleConnsPerHost:    maxIdle,
			IdleConnTimeout:        idleTimeout,
			MaxResponseHeaderBytes: maxAnswerHeaderBytes,
			DisableCompression:     true,
		}),
	}, nil
}

// Ask asks about the run that identity stands for. With a wait, which is a
// whole number of seconds up to MaxWait, the platform holds back the answer
// that the run is still active. An error says that there is no answer, and
// never that the run is active or not. It quotes nothing that the platform sent,
// which can be the identity.
func (c *Client) Ask(ctx context.Context, identity string, wait time.Duration) (Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, wait+c.timeout)
	defer cancel()
	form := url.Values{"token": {identity}}
	if wait > 0 {
		form.Set("wait", strconv.Itoa(int(wait/time.Second)))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, strings.NewReader(form.Encode()))
	if err != nil {
		return Answer{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// A question changes nothing. So net/http may ask it again when the kept
	// connection that it took was closed at the other end. With no value, the
	// header is not sent.
	request.Header["Idempotency-Key"] = nil
	response, err := c.transport.RoundTrip(request)
	if err != nil {
		return Answer{}, observability.WithoutServerText(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err != nil {
		return Answer{}, fmt.Errorf("read the answer: %w", observability.WithoutServerText(err))
	}
	if response.StatusCode != http.StatusOK {
		return Answer{}, fmt.Errorf("the answer has status %d", response.StatusCode)
	}
	if len(body) > maxAnswerBytes {
		return Answer{}, fmt.Errorf("the answer is longer than %d bytes", maxAnswerBytes)
	}
	return parse(body)
}

// parse reads an answer. It takes a field only in its exact spelling and
// passes over those that it does not know, so that a platform can add one.
func parse(body []byte) (Answer, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return Answer{}, errors.New("the answer is not a JSON object")
	}
	switch active := fields["active"]; {
	case bytes.Equal(active, []byte("false")):
		return Answer{}, nil
	case !bytes.Equal(active, []byte("true")):
		return Answer{}, errors.New(`the answer does not say "active" with true or false`)
	}
	// What is missing or has another type stays empty, which no check accepts.
	text := func(of map[string]json.RawMessage, name string) string {
		var value string
		_ = json.Unmarshal(of[name], &value)
		return value
	}
	var run map[string]json.RawMessage
	_ = json.Unmarshal(fields["run"], &run)
	answer := Answer{Active: true, RunID: text(run, "id"), Scope: text(fields, "scope")}
	if !ValidName(answer.RunID) || !ValidName(answer.Scope) {
		return Answer{}, errors.New("the answer names no run.id and scope of 1 to 63 lower-case letters, digits and hyphens")
	}
	expires, err := time.Parse(TimeLayout, text(fields, "expires_at"))
	// time.Parse takes a fraction of a second that its layout does not name.
	if err != nil || expires.Nanosecond() != 0 {
		return Answer{}, errors.New("the answer has no expires_at in UTC and whole seconds")
	}
	answer.ExpiresAt = expires
	return answer, nil
}
