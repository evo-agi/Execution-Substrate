package publish

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"execution-substrate/ags/config"
	arscontract "execution-substrate/ars/contract"
)

// net/http goes on making a connection after the request that wanted it has
// ended. A registry that does not answer must not keep such connections of
// AGS for as long as it likes.
func TestRegistryClientGivesUpConnectionsWithItsTimeout(t *testing.T) {
	t.Parallel()

	t.Run("a registry that takes connections and says nothing", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if newRegistryClient(t, listener.Addr().String()).checkReady(t.Context()) {
			t.Fatal("a registry that says nothing is ready")
		}
		connection, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		if err := connection.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, connection); err != nil {
			t.Errorf("10 seconds after the request ended its connection is still there, with a timeout of 1: %v", err)
		}
	})
	t.Run("a registry that takes no connection", func(t *testing.T) {
		t.Parallel()
		address := fullListener(t)
		client := newRegistryClient(t, address)
		transport := registryTransport(client)
		if transport.DialContext == nil {
			t.Fatal("AGS sets no limit for making a connection")
		}
		ended := make(chan error, 1)
		start := time.Now()
		go func() {
			connection, err := transport.DialContext(context.Background(), "tcp", address)
			if err == nil {
				_ = connection.Close()
			}
			ended <- err
		}()
		select {
		case err := <-ended:
			var limit net.Error
			if !errors.As(err, &limit) || !limit.Timeout() {
				t.Errorf("the connection ended with %v, want a timeout", err)
			}
			if after := time.Since(start); after < client.client.Timeout {
				t.Errorf("AGS gave up the connection after %v, before its timeout of %v", after, client.client.Timeout)
			}
		case <-time.After(20 * time.Second):
			t.Error("after 20 seconds AGS still tries to connect, with a timeout of 1")
		}
	})
}

func TestRegistryClientKeepsConnectionsOnlyForAWhile(t *testing.T) {
	client := newRegistryClient(t, "127.0.0.1:1")
	transport := registryTransport(client)
	if transport.TLSHandshakeTimeout != client.client.Timeout {
		t.Errorf("a TLS handshake may take %v, want the request's timeout of %v", transport.TLSHandshakeTimeout, client.client.Timeout)
	}
	if transport.IdleConnTimeout != 90*time.Second {
		t.Errorf("AGS keeps a connection that no request uses for %v, want 90 seconds", transport.IdleConnTimeout)
	}
}

// A redirect is the registry's answer. Followed, it would send the bytes of
// an upload to any address the registry names, and leave a connection open to
// each.
func TestRegistryClientFollowsNoRedirect(t *testing.T) {
	var followed atomic.Int32
	healthy := func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		_, _ = io.WriteString(w, `{"status":"healthy","ready":true}`)
	}
	other := httptest.NewServer(http.HandlerFunc(healthy))
	defer other.Close()

	for name, target := range map[string]string{"another path of the registry": "/moved", "another address": other.URL + "/moved"} {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int32
			registry := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/moved" {
					healthy(w, r)
					return
				}
				asked.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", target)
				w.WriteHeader(http.StatusTemporaryRedirect)
			}))
			client := newRegistryClient(t, registry.Listener.Addr().String())
			registry.TLS = &tls.Config{Certificates: registryTransport(client).TLSClientConfig.Certificates}
			registry.StartTLS()
			defer registry.Close()

			if client.checkReady(t.Context()) {
				t.Error("a registry that answers /health with a redirect is ready")
			}
			for what, err := range map[string]error{
				"an upload":      client.putBlob(t.Context(), "sha256:"+strings.Repeat("ab", 32), []byte("blob")),
				"a registration": client.registerArtifact(t.Context(), arscontract.RegisterArtifactRequest{}),
			} {
				var status *registryStatusError
				if !errors.As(err, &status) || status.status != http.StatusTemporaryRedirect {
					t.Errorf("%s answered with a redirect gives %v, want the registry's status 307", what, err)
				}
			}
			if asked.Load() != 3 || followed.Load() != 0 {
				t.Errorf("the registry got %d requests and the address in its answer %d, want 3 and 0", asked.Load(), followed.Load())
			}
		})
	}
}

func registryTransport(client *dependencyClient) *http.Transport {
	return client.client.Transport.(interface{ Unwrap() http.RoundTripper }).Unwrap().(*http.Transport)
}

// newRegistryClient returns AGS's client for a registry at address, with a
// timeout of 1 second. The registry's certificate is the client's own.
func newRegistryClient(t *testing.T, address string) *dependencyClient {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"registry.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	certFile, keyFile := filepath.Join(folder, "client.pem"), filepath.Join(folder, "client-key.pem")
	for name, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: certificate},
		keyFile:  {Type: "PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(name, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	client, err := newDependencyClient(config.DependencyConfig{
		BaseURL: "https://" + address, ServerName: "registry.example", RootCAFile: certFile,
		ClientCertFile: certFile, ClientKeyFile: keyFile, TimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// fullListener returns the address of a socket that listens and whose queue is
// full, so the system answers no further connection. It skips the test on a
// system whose queue does not fill up.
func fullListener(t *testing.T) string {
	t.Helper()
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(socket) })
	if err := syscall.Bind(socket, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	// macOS takes a queue of 0 as the longest it has.
	if err := syscall.Listen(socket, 1); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.Getsockname(socket)
	if err != nil {
		t.Fatal(err)
	}
	address := fmt.Sprintf("127.0.0.1:%d", name.(*syscall.SockaddrInet4).Port)
	refused := 0
	for range 100 {
		connection, err := net.DialTimeout("tcp", address, 300*time.Millisecond)
		if err != nil {
			// The first time it can be the machine that is slow.
			if refused++; refused == 2 {
				return address
			}
			continue
		}
		t.Cleanup(func() { _ = connection.Close() })
	}
	t.Skip("this system's queue for a listening socket does not fill up")
	return ""
}
