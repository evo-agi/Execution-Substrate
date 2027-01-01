// Package vendorclient sends requests to a model vendor: each one once, over a
// connection of its own whose certificate it has checked, and nowhere else
// (.docs/system_overview/model_access_governance.md, section 5, "The connection
// to the vendor").
package vendorclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync/atomic"
	"time"
)

const (
	connectTimeout       = 10 * time.Second
	firstAnswerTimeout   = 10 * time.Minute
	silenceTimeout       = 5 * time.Minute
	maxAnswerHeaderBytes = 64 << 10
)

// Client sends requests to a vendor.
type Client struct {
	transport *http.Transport
	connect   time.Duration
	silence   time.Duration
}

// New returns the client that MAGS runs with. It trusts the certificate
// issuers of the system and nobody else.
func New() (*Client, error) {
	// Go lets these two replace the issuers of the system.
	for _, name := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if err := os.Unsetenv(name); err != nil {
			return nil, err
		}
	}
	issuers, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load the certificate issuers of the system: %w", err)
	}
	return newClient(issuers, (&net.Dialer{Timeout: connectTimeout}).DialContext), nil
}

// Dial opens a network connection.
type Dial func(ctx context.Context, network, address string) (net.Conn, error)

// NewStandIn returns a client for tests: it trusts only issuers, and dial
// decides where its connections go. Everything else is as in New.
func NewStandIn(issuers *x509.CertPool, dial Dial) *Client {
	return newClient(issuers, dial)
}

func newClient(issuers *x509.CertPool, dial Dial) *Client {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	c := &Client{connect: connectTimeout, silence: silenceTimeout}
	// The transport is used without an http.Client, which would follow
	// redirects and take the vendor key along. Without kept connections it
	// has no reason to send a request a second time.
	c.transport = &http.Transport{
		Proxy: nil,
		// net/http goes on making a connection after its request has given it
		// up. So the end of the request does not end these two steps, and
		// each has a limit of its own.
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, c.connect)
			defer cancel()
			return dial(ctx, network, address)
		},
		TLSHandshakeTimeout:    connectTimeout,
		TLSClientConfig:        &tls.Config{RootCAs: issuers, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  firstAnswerTimeout,
		MaxResponseHeaderBytes: maxAnswerHeaderBytes,
		Protocols:              protocols,
	}
	return c
}

// NotSentError says that no part of a request reached the vendor.
type NotSentError struct{ err error }

func (e *NotSentError) Error() string { return e.err.Error() }
func (e *NotSentError) Unwrap() error { return e.err }

var (
	errConnectTimeout = errors.New("no verified connection in time")
	errSilence        = errors.New("the vendor stopped sending")
	errNoAnswer       = errors.New("the vendor gave no answer in time")
)

// Post sends one request and returns the vendor's answer, whatever its
// status. The error is a *NotSentError when nothing was sent. The answer ends
// with an error when the vendor falls silent. Once ctx is done there is no
// answer, and one that has begun ends with an error. No error that comes after
// the request was sent quotes what the vendor sent.
func (c *Client) Post(ctx context.Context, url string, header http.Header, body []byte) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		cancel(nil)
		return nil, &NotSentError{err: err}
	}
	// Without GetBody the transport cannot send the body again.
	request.GetBody = nil
	request.Header = header
	// MAGS reads the answer as it passes. With this header set, the transport
	// neither asks for compression nor undoes it.
	request.Header.Set("Accept-Encoding", "identity")

	var connected atomic.Bool
	connect := time.AfterFunc(c.connect, func() {
		if !connected.Load() {
			cancel(errConnectTimeout)
		}
	})
	defer connect.Stop()
	// The transport calls GotConn when the certificate has passed and before
	// it writes the first byte.
	request = request.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	}))

	answer, err := c.transport.RoundTrip(request)
	// The transport still hands over an answer that comes in just after the
	// request is cancelled.
	if cause := context.Cause(ctx); err == nil && cause != nil {
		answer.Body.Close()
		err = cause
	}
	if err != nil {
		if connected.Load() {
			err = withoutQuote(ctx, err)
		} else {
			err = &NotSentError{err: err}
		}
		cancel(nil)
		return nil, err
	}
	answer.Body = &answerBody{
		ReadCloser: answer.Body, ctx: ctx, cancel: cancel, limit: c.silence,
		silence: time.AfterFunc(c.silence, func() { cancel(errSilence) }),
	}
	return answer, nil
}

// errNotHTTP stands for an error about what the vendor sent.
var errNotHTTP = errors.New("the vendor's answer breaks the rules of HTTP")

// withoutQuote returns what may go into a log about an error that comes after
// the request was sent. net/http puts a line of an answer that it cannot read
// into its error, and the vendor can write anything there, also the key that it
// got.
func withoutQuote(ctx context.Context, err error) error {
	var connection *net.OpError
	var limit net.Error
	switch cause := context.Cause(ctx); {
	case cause != nil:
		return cause
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return io.ErrUnexpectedEOF
	case errors.As(err, &connection):
		return connection
	case errors.As(err, &limit) && limit.Timeout():
		return errNoAnswer
	default:
		return errNotHTTP
	}
}

// answerBody is the body of an answer. It fails when a read waits too long,
// and it never ends in order once its request is cancelled.
type answerBody struct {
	io.ReadCloser
	ctx     context.Context
	cancel  context.CancelCauseFunc
	limit   time.Duration
	silence *time.Timer
}

func (b *answerBody) Read(p []byte) (int, error) {
	b.silence.Reset(b.limit)
	n, err := b.ReadCloser.Read(p)
	b.silence.Stop()
	// A vendor that sees the connection close can still end its answer in
	// order, and the transport may read that end first.
	if err != nil && (err != io.EOF || context.Cause(b.ctx) != nil) {
		err = withoutQuote(b.ctx, err)
	}
	return n, err
}

func (b *answerBody) Close() error {
	b.silence.Stop()
	b.cancel(nil)
	return b.ReadCloser.Close()
}
