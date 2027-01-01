// Package addon asks an add-on whether it is ready to serve a run, as
// .docs/system_overview/addons.md, section 4, describes.
package addon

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
	"net/http/httptrace"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	esconfig "execution-substrate/es/config"
	"execution-substrate/internal/callerauth"
	"execution-substrate/internal/observability"
)

const maxHealthBodyBytes = 64 * 1024

var (
	errHealthBodyNotObject = errors.New("health answer body is not one JSON object")
	errHealthBodyTooLarge  = errors.New("health answer body is larger than 64 KiB")
	errHealthBodyRepeated  = errors.New("health answer body repeats a key")
	errHealthAnswerBroken  = errors.New("health answer is broken or ends too early")
)

// Client asks one add-on whether it is ready. New builds it from the add-on's
// settings; CheckReady makes the question.
type Client struct {
	name      string
	healthURL *url.URL
	timeout   time.Duration
	dialer    *net.Dialer
	transport http.RoundTripper
}

// New reads the files that the settings name. It asks nothing yet.
func New(settings esconfig.AddonConfig) (*Client, error) {
	if err := settings.Validate("addon"); err != nil {
		return nil, err
	}
	certificate, err := tls.LoadX509KeyPair(settings.ClientCertFile, settings.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("add-on %s: load client certificate: %w", settings.Name, err)
	}
	rootPEM, err := os.ReadFile(settings.RootCAFile)
	if err != nil {
		return nil, fmt.Errorf("add-on %s: read root ca: %w", settings.Name, err)
	}
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(rootPEM) {
		return nil, fmt.Errorf("add-on %s: append root ca: no valid certificates found", settings.Name)
	}
	healthURL, err := url.Parse(settings.HealthURL)
	if err != nil {
		return nil, fmt.Errorf("add-on %s: parse health url: %w", settings.Name, err)
	}
	id, err := callerauth.ParseSPIFFEID(settings.SPIFFEID)
	if err != nil {
		return nil, fmt.Errorf("add-on %s: parse spiffe id: %w", settings.Name, err)
	}
	expectedSPIFFE := id.String()

	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      rootCAs,
		Certificates: []tls.Certificate{certificate},
		// The server's host name is not the add-on's identity, so Go's name
		// check is off and VerifyConnection below verifies the chain and the
		// SPIFFE URI SAN itself. VerifyConnection runs for a resumed
		// connection too; VerifyPeerCertificate does not.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("server presented no certificate")
			}
			leaf := state.PeerCertificates[0]
			if leaf.IsCA || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
				return errors.New("server certificate is a CA certificate or may sign certificates or CRLs")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			options := x509.VerifyOptions{
				Roots:         rootCAs,
				Intermediates: intermediates,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				CurrentTime:   time.Now(),
			}
			if _, err := leaf.Verify(options); err != nil {
				return err
			}
			if len(leaf.URIs) != 1 || leaf.URIs[0].String() != expectedSPIFFE {
				return errors.New("server certificate is not the add-on's SPIFFE ID")
			}
			return nil
		},
	}

	timeout := time.Duration(settings.TimeoutSeconds) * time.Second
	dialer := &net.Dialer{
		Timeout: timeout,
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig:     tlsConfig,
		DisableCompression:  true,
		DisableKeepAlives:   true,
	}
	return &Client{
		name:      settings.Name,
		healthURL: healthURL,
		timeout:   timeout,
		dialer:    dialer,
		transport: observability.WrapRoundTripper("execution", "addon-"+settings.Name, true, transport),
	}, nil
}

// CheckReady returns nil when the add-on says that it could serve a run now.
func (c *Client) CheckReady(ctx context.Context) error {
	requestCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var gotFirstResponseByte atomic.Bool
	requestCtx = httptrace.WithClientTrace(requestCtx, &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			gotFirstResponseByte.Store(true)
		},
	})
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, c.healthURL.String(), nil)
	if err != nil {
		return c.askFailed(err)
	}
	response, err := c.transport.RoundTrip(request)
	if err != nil {
		if gotFirstResponseByte.Load() {
			return c.answerError(requestCtx)
		}
		return c.askFailed(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return c.notReady("health answer status is %d, want 200", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxHealthBodyBytes+1))
	if err != nil {
		return c.answerError(requestCtx)
	}
	if len(body) > maxHealthBodyBytes {
		return c.notReady("%s", errHealthBodyTooLarge.Error())
	}
	if err := checkHealthBody(body); err != nil {
		return c.notReady("%s", err.Error())
	}
	return nil
}

func (c *Client) askFailed(err error) error {
	return fmt.Errorf("add-on %s is not ready: %w", c.name, observability.LogTextError(err))
}

func (c *Client) answerError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("add-on %s is not ready: health answer did not end before the context did: %w", c.name, err)
	}
	return c.notReady("%s", errHealthAnswerBroken.Error())
}

func (c *Client) notReady(format string, args ...any) error {
	return fmt.Errorf("add-on %s is not ready: %s", c.name, fmt.Sprintf(format, args...))
}

func checkHealthBody(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil {
		return errHealthBodyNotObject
	}
	delimiter, ok := token.(json.Delim)
	if !ok || delimiter != '{' {
		return errHealthBodyNotObject
	}
	seen := map[string]struct{}{}
	statusPresent := false
	statusHealthy := false
	readyPresent := false
	readyTrue := false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return errHealthBodyNotObject
		}
		key := token.(string)
		if _, repeated := seen[key]; repeated {
			return errHealthBodyRepeated
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return errHealthBodyNotObject
		}
		if err := checkNoRepeatedKeys(raw); err != nil {
			return err
		}
		switch key {
		case "status":
			statusPresent = true
			var value string
			// A value of another JSON type leaves the zero string, which is
			// not "healthy".
			_ = json.Unmarshal(raw, &value)
			if value == "healthy" {
				statusHealthy = true
			}
		case "ready":
			readyPresent = true
			var value bool
			// A value of another JSON type leaves the zero bool, which is not true.
			_ = json.Unmarshal(raw, &value)
			if value {
				readyTrue = true
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return errHealthBodyNotObject
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errHealthBodyNotObject
	}
	if !statusPresent {
		return errors.New("health answer has no status")
	}
	if !statusHealthy {
		return errors.New(`health answer status is not "healthy"`)
	}
	if !readyPresent {
		return errors.New("health answer has no ready")
	}
	if !readyTrue {
		return errors.New("health answer ready is not true")
	}
	return nil
}

func checkNoRepeatedKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	return checkJSONValueNoRepeatedKeys(decoder)
}

func checkJSONValueNoRepeatedKeys(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return errHealthBodyNotObject
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return errHealthBodyNotObject
			}
			key := token.(string)
			if _, repeated := seen[key]; repeated {
				return errHealthBodyRepeated
			}
			seen[key] = struct{}{}
			if err := checkJSONValueNoRepeatedKeys(decoder); err != nil {
				return err
			}
		}
		if _, err := decoder.Token(); err != nil {
			return errHealthBodyNotObject
		}
	case '[':
		for decoder.More() {
			if err := checkJSONValueNoRepeatedKeys(decoder); err != nil {
				return err
			}
		}
		if _, err := decoder.Token(); err != nil {
			return errHealthBodyNotObject
		}
	}
	return nil
}
