// Package storeconfig is the configuration group secret_store of a service,
// and opens the store that it names. It is the one place that knows which
// kinds of store there are
// (.docs/system_overview/secret_store.md, sections 4 and 8).
package storeconfig

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"execution-substrate/internal/pathtrust"
	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/vault"
)

// typeVault is the only kind of store there is.
const typeVault = "vault"

const maxTimeoutSeconds = 60

// maxPEMFileBytes bounds what is read of each file.
const maxPEMFileBytes = 1 << 20

// Config is the group secret_store.
type Config struct {
	Type           string `json:"type"`
	BaseURL        string `json:"base_url"`
	ServerName     string `json:"server_name"`
	RootCAFile     string `json:"root_ca_file"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	Role           string `json:"role"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// Validate checks everything that can be checked without reading a file.
func (c Config) Validate() error {
	if c.Type != typeVault {
		return fmt.Errorf("secret_store.type must be %q", typeVault)
	}
	if _, err := vault.ParseBaseURL(c.BaseURL); err != nil {
		return fmt.Errorf("secret_store.base_url %w", err)
	}
	if c.ServerName == "" {
		return errors.New("secret_store.server_name is required")
	}
	for _, file := range []struct{ key, path string }{
		{"root_ca_file", c.RootCAFile},
		{"client_cert_file", c.ClientCertFile},
		{"client_key_file", c.ClientKeyFile},
	} {
		if !filepath.IsAbs(file.path) {
			return fmt.Errorf("secret_store.%s must be an absolute path", file.key)
		}
	}
	if err := secretstore.CheckName("secret_store.role", c.Role); err != nil {
		return err
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > maxTimeoutSeconds {
		return fmt.Errorf("secret_store.timeout_seconds must be between 1 and %d", maxTimeoutSeconds)
	}
	return nil
}

// TrustedPaths are the files that c names, which a service holds to the
// parent-folder rule with its others before it opens any (internal/pathtrust).
func (c Config) TrustedPaths() []pathtrust.Path {
	return []pathtrust.Path{
		{Name: "secret_store.root_ca_file", Value: c.RootCAFile},
		{Name: "secret_store.client_cert_file", Value: c.ClientCertFile},
		{Name: "secret_store.client_key_file", Value: c.ClientKeyFile},
	}
}

// Open reads the files that the configuration names and returns the store.
// It does not talk to the store: a service finds out whether the store
// answers when it reads its secrets or calls Signer.Check. service is the
// name that the service's log lines carry.
func (c Config) Open(service string) (secretstore.Store, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	rootPEM, err := readFile("root_ca_file", c.RootCAFile, false)
	if err != nil {
		return nil, err
	}
	rootCAs, err := certificatePool(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("secret_store.root_ca_file: %w", err)
	}
	certificatePEM, err := readFile("client_cert_file", c.ClientCertFile, false)
	if err != nil {
		return nil, err
	}
	keyPEM, err := readFile("client_key_file", c.ClientKeyFile, true)
	if err != nil {
		return nil, err
	}
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("secret_store.client_cert_file and client_key_file: %w", err)
	}
	return vault.New(vault.Settings{
		Service:     service,
		BaseURL:     c.BaseURL,
		ServerName:  c.ServerName,
		RootCAs:     rootCAs,
		Certificate: certificate,
		Role:        c.Role,
		Timeout:     time.Duration(c.TimeoutSeconds) * time.Second,
	})
}

// readFile reads a regular file. One that holds a private key must be closed
// to other users. The checks are on the opened file, so they judge the file
// that is read.
func readFile(key, path string, private bool) ([]byte, error) {
	// Without O_NONBLOCK, opening a named pipe waits until somebody writes.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open secret_store.%s: %w", key, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect secret_store.%s: %w", key, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secret_store.%s %s is not a regular file", key, path)
	}
	if private && info.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("secret_store.%s %s has mode %04o; take away what other users may do with chmod o-rwx", key, path, info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPEMFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read secret_store.%s: %w", key, err)
	}
	if len(data) > maxPEMFileBytes {
		return nil, fmt.Errorf("secret_store.%s %s is longer than %d bytes", key, path, maxPEMFileBytes)
	}
	return data, nil
}

// certificatePool returns the certificates of a PEM file. Every block must be
// one, a damaged one included, which pem.Decode passes over: a pool that
// silently leaves one out would refuse the store for a reason nobody sees.
func certificatePool(data []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	count := 0
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("holds a PEM block of type %q; it must hold certificates only", block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("holds a certificate that cannot be read: %w", err)
		}
		pool.AddCert(certificate)
		count++
	}
	if count == 0 {
		return nil, errors.New("holds no PEM certificate")
	}
	if bytes.Count(data, []byte("-----BEGIN")) != count {
		return nil, errors.New("holds a damaged PEM block")
	}
	return pool, nil
}
