package observability

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
)

// ConnectionProblem says in words of its own what err is, the error of a
// request to server that got no whole answer. The text of an error of
// net/http, crypto/tls or crypto/x509 can repeat what the other side sent:
// parts of its answer, with a secret in them for example, or, before anything
// shows that it is server, names in its certificate. Only the text of a
// *net.OpError is passed on. It holds the address, and the words that the
// operating system or crypto/tls has for a fault.
func ConnectionProblem(err error, server string) string {
	var (
		limit       net.Error
		network     *net.OpError
		certificate *tls.CertificateVerificationError
		otherCA     x509.UnknownAuthorityError
		otherName   x509.HostnameError
		invalid     x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &network):
		return network.Error()
	case errors.As(err, &limit) && limit.Timeout():
		return "it did not answer in time"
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
		return "what answers there does not speak HTTPS as " + server + " does"
	}
}
