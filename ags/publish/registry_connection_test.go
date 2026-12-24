package publish

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"execution-substrate/ags/config"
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
		transport := newRegistryClient(t, address).client.Transport.(interface{ Unwrap() http.RoundTripper }).Unwrap().(*http.Transport)
		if transport.DialContext == nil {
			t.Fatal("AGS sets no limit for making a connection")
		}
		ended := make(chan error, 1)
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
		case <-time.After(20 * time.Second):
			t.Error("after 20 seconds AGS still tries to connect, with a timeout of 1")
		}
	})
}

// newRegistryClient returns AGS's client for a registry at address, with a
// timeout of 1 second.
func newRegistryClient(t *testing.T, address string) *dependencyClient {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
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
