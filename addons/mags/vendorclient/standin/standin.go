// Package standin is a model vendor for tests. It listens on this host with
// a certificate for the real vendor's name from an issuer of its own, so a
// test needs neither the vendor nor one of its keys.
package standin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"execution-substrate/addons/mags/vendorclient"
)

// Host is the name on the certificate of a Vendor.
const Host = "api.anthropic.com"

// Vendor is a running stand-in.
type Vendor struct {
	Issuers *x509.CertPool
	// IssuerPEM is the one certificate in Issuers.
	IssuerPEM []byte
	Address   string

	mu     sync.Mutex
	dialed []string
}

// Start runs a stand-in that answers with handler until the test ends. host is
// the name on its certificate.
func Start(t testing.TB, host string, handler http.Handler) *Vendor {
	t.Helper()
	issuer, issuerKey := certificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "stand-in issuer"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	leaf, leafKey := certificate(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, issuer, issuerKey)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Go sees that a client has hung up only after the body is read.
		body, err := io.ReadAll(r.Body)
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		handler.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: leafKey}}}
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	issuers := x509.NewCertPool()
	issuers.AddCert(issuer)
	return &Vendor{
		Issuers:   issuers,
		IssuerPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw}),
		Address:   server.Listener.Addr().String(),
	}
}

// Client returns a client whose every connection goes to the stand-in.
func (v *Vendor) Client() *vendorclient.Client { return vendorclient.NewStandIn(v.Issuers, v.Dial) }

// Dial connects to the stand-in, whatever the address.
func (v *Vendor) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	v.mu.Lock()
	v.dialed = append(v.dialed, address)
	v.mu.Unlock()
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, v.Address)
}

// Dialed returns the addresses that the client asked for.
func (v *Vendor) Dialed() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.dialed...)
}

func certificate(t testing.TB, template, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(1)
	template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	if parent == nil {
		parent, parentKey = template, key
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed, key
}
