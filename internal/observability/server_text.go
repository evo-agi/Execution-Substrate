package observability

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
)

// WithoutServerText returns err with words of its own as its text, for a log
// line about a request that a server did not answer. An error of net/http,
// crypto/tls or crypto/x509 can quote the server: a line of its answer, or a
// name in its certificate. A server that got a secret can send it back there.
// errors.Is and errors.As still find err.
func WithoutServerText(err error) error {
	return serverError{err}
}

type serverError struct{ err error }

func (e serverError) Unwrap() error { return e.err }

// Error passes on the text of a *net.OpError only. It holds an address, and the
// words that the operating system or crypto/tls has for a fault.
func (e serverError) Error() string {
	var (
		network     *net.OpError
		certificate *tls.CertificateVerificationError
		otherIssuer x509.UnknownAuthorityError
		otherName   x509.HostnameError
		invalid     x509.CertificateInvalidError
		limit       net.Error
	)
	switch {
	case errors.Is(e.err, context.Canceled):
		return "the request was given up"
	case errors.As(e.err, &network):
		return network.Error()
	case errors.As(e.err, &limit) && limit.Timeout():
		return "there was no answer in time"
	case errors.As(e.err, &otherIssuer):
		return "the server's certificate is not from a trusted issuer"
	case errors.As(e.err, &otherName):
		return "the server's certificate is for another name"
	case errors.As(e.err, &invalid) && invalid.Reason == x509.Expired:
		return "the server's certificate has ended or is not valid yet"
	case errors.As(e.err, &certificate):
		return "the server's certificate cannot be trusted"
	case errors.Is(e.err, io.EOF), errors.Is(e.err, io.ErrUnexpectedEOF):
		return "the connection ended before the whole answer was there"
	default:
		return "the server's answer cannot be read"
	}
}

// unsolicited begins the one line that net/http writes into the standard log
// about a server of an HTTP/1 connection. What the server sent comes after it.
const unsolicited = "Unsolicited response received on idle HTTP channel"

// LogOutput returns the writer for the standard log of a program that asks
// other servers. It leaves out what net/http quotes there when a server sends
// something that nobody asked for, such as the same answer once more. An answer
// can hold a secret.
func LogOutput(output io.Writer) io.Writer { return logWriter{output} }

type logWriter struct{ output io.Writer }

func (w logWriter) Write(line []byte) (int, error) {
	text := string(line)
	if before, _, found := strings.Cut(text, unsolicited); found {
		text = before + unsolicited + " (its text is left out)\n"
	}
	if _, err := io.WriteString(w.output, text); err != nil {
		return 0, err
	}
	return len(line), nil
}
