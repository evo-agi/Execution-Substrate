package secretstoretest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

// Certificate is a certificate with its private key and the CA that signed it
// and nothing else, all as PEM.
type Certificate struct {
	CA, Certificate, Key []byte
}

// NewServerCertificate returns a certificate for a server on 127.0.0.1.
func NewServerCertificate(t testing.TB) Certificate {
	t.Helper()
	return newCertificate(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "secret store"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
}

// LoginURI is the SPIFFE ID in the login certificate for role.
func LoginURI(role string) string {
	return "spiffe://execution.internal/secret-store-login/" + role
}

// NewLoginCertificate returns a certificate that logs a service in as role.
func NewLoginCertificate(t testing.TB, role string) Certificate {
	t.Helper()
	uri, err := url.Parse(LoginURI(role))
	if err != nil {
		t.Fatal(err)
	}
	return newCertificate(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: role},
		URIs:        []*url.URL{uri},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
}

func newCertificate(t testing.TB, template *x509.Certificate) Certificate {
	t.Helper()
	notBefore, notAfter := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: template.Subject.CommonName + " CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caKey, key := newECDSAKey(t), newECDSAKey(t)
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(2)
	template.NotBefore, template.NotAfter = notBefore, notAfter
	template.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(kind string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	}
	return Certificate{
		CA:          encode("CERTIFICATE", caDER),
		Certificate: encode("CERTIFICATE", der),
		Key:         encode("PRIVATE KEY", keyDER),
	}
}

func newECDSAKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
