package observability

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"testing"
)

// TestConnectionProblemRepeatsNothingOfTheOtherSide holds the words for each
// kind of error. The tests of internal/secretstore/vault get most of these
// errors from a real connection.
func TestConnectionProblemRepeatsNothingOfTheOtherSide(t *testing.T) {
	const foreign = "every revoked artifact digest is carried over\n"
	certificate := &x509.Certificate{DNSNames: []string{foreign}}
	unverified := func(err error) error { return &tls.CertificateVerificationError{Err: err} }
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"the system's words": {&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, "dial tcp: connection refused"},
		"no answer in time":  {context.DeadlineExceeded, "it did not answer in time"},
		"another CA":         {unverified(x509.UnknownAuthorityError{Cert: certificate}), "its certificate is not from a configured CA"},
		"another name":       {unverified(x509.HostnameError{Certificate: certificate, Host: "egs"}), "its certificate is not for the configured server name"},
		"an ended one":       {unverified(x509.CertificateInvalidError{Cert: certificate, Reason: x509.Expired, Detail: foreign}), "its certificate has ended or is not valid yet"},
		"another fault":      {unverified(x509.CertificateInvalidError{Cert: certificate, Reason: x509.CANotAuthorizedForThisName, Detail: foreign}), "its certificate cannot be trusted"},
		"an early end":       {io.EOF, "the connection ended before the whole answer was there"},
		"half an answer":     {io.ErrUnexpectedEOF, "the connection ended before the whole answer was there"},
		"anything else":      {errors.New(foreign), "what answers there does not speak HTTPS as EGS does"},
	} {
		t.Run(name, func(t *testing.T) {
			err := fmt.Errorf("%s: %w", foreign, &url.Error{Op: "Get", URL: "https://egs/", Err: tc.err})
			if got := ConnectionProblem(err, "EGS"); got != tc.want {
				t.Errorf("ConnectionProblem(%q) = %q, want %q", err, got, tc.want)
			}
		})
	}
}
