package storeconfig_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/secretstoretest"
	"execution-substrate/internal/secretstore/storeconfig"
)

func TestOpenedStoreReadsAndSigns(t *testing.T) {
	t.Parallel()

	server := secretstoretest.NewServer(t, "es")
	server.Memory.PutSecret("nomad-token", "value")
	public := server.Memory.AddSigningKey("signing-1")
	store, err := server.Config().Open("es")
	if err != nil {
		t.Fatal(err)
	}
	if secret, err := store.Read(t.Context(), "nomad-token"); err != nil || secret != "value" {
		t.Errorf("Read = %q, %v", secret, err)
	}
	signer, err := secretstore.NewSigner(store, "signing-1", public)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Check(t.Context()); err != nil {
		t.Errorf("Check: %v", err)
	}
}

// A service that starts before its store does must learn that from its first
// call, not from Open, which only reads the configuration.
func TestOpenDoesNotAskTheStore(t *testing.T) {
	t.Parallel()

	server := secretstoretest.NewServer(t, "es")
	server.Memory.SetAvailable(false)
	store, err := server.Config().Open("es")
	if err != nil {
		t.Fatalf("Open while the store is sealed: %v", err)
	}
	if _, err := store.Read(t.Context(), "nomad-token"); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Errorf("Read while the store is sealed: %v", err)
	}
}

// A store that takes the connection and never answers holds a service up for
// the configured time and no longer.
func TestOpenedStoreGivesUpAfterTheConfiguredTime(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := secretstoretest.WriteConfig(t, "https://"+listener.Addr().String(), "ags", secretstoretest.NewServerCertificate(t), secretstoretest.NewLoginCertificate(t, "ags"))
	config.TimeoutSeconds = 1
	store, err := config.Open("ags")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() {
		_, err := store.Read(t.Context(), "token")
		ended <- err
	}()
	select {
	case err := <-ended:
		if !errors.Is(err, secretstore.ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Read: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Error("Read still waits after 20 seconds, with a timeout of 1")
	}
}

// Not parallel: it reads the log of the whole process.
func TestOpenedStoreLogsUnderTheServicesName(t *testing.T) {
	var lines bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&lines)
	defer log.SetOutput(previous)

	server := secretstoretest.NewServer(t, "ags")
	server.Memory.PutSecret("token", "value")
	store, err := server.Config().Open("artifact-governance")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(t.Context(), "token"); err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(lines.String(), `"service":"artifact-governance"`); count != 2 {
		t.Errorf("%d log lines name the service, want one for the login and one for the secret:\n%s", count, lines.String())
	}
}

func TestValidateNamesTheKeyThatIsWrong(t *testing.T) {
	t.Parallel()

	good := storeconfig.Config{
		Type:           "vault",
		BaseURL:        "https://127.0.0.1:8200",
		ServerName:     "127.0.0.1",
		RootCAFile:     "/etc/ca.pem",
		ClientCertFile: "/etc/cert.pem",
		ClientKeyFile:  "/etc/key.pem",
		Role:           "ags",
		TimeoutSeconds: 1,
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("the good configuration: %v", err)
	}
	longest := good
	longest.TimeoutSeconds = 60
	if err := longest.Validate(); err != nil {
		t.Fatalf("a timeout of 60 seconds: %v", err)
	}
	for _, test := range []struct {
		change func(*storeconfig.Config)
		want   string
	}{
		{func(c *storeconfig.Config) { c.Type = "" }, `secret_store.type must be "vault"`},
		{func(c *storeconfig.Config) { c.Type = "Vault" }, `secret_store.type must be "vault"`},
		{func(c *storeconfig.Config) { c.Type = "memory" }, `secret_store.type must be "vault"`},
		{func(c *storeconfig.Config) { c.BaseURL = "http://127.0.0.1:8200" }, "secret_store.base_url must be an https URL with a host and without a user, path, query or fragment"},
		{func(c *storeconfig.Config) { c.ServerName = "" }, "secret_store.server_name is required"},
		{func(c *storeconfig.Config) { c.RootCAFile = "" }, "secret_store.root_ca_file must be an absolute path"},
		{func(c *storeconfig.Config) { c.RootCAFile = "ca.pem" }, "secret_store.root_ca_file must be an absolute path"},
		{func(c *storeconfig.Config) { c.ClientCertFile = "./cert.pem" }, "secret_store.client_cert_file must be an absolute path"},
		{func(c *storeconfig.Config) { c.ClientKeyFile = "key.pem" }, "secret_store.client_key_file must be an absolute path"},
		{func(c *storeconfig.Config) { c.Role = "" }, `secret_store.role "" is not 1 to 63 lower-case letters, digits and single hyphens between them, starting with a letter`},
		{func(c *storeconfig.Config) { c.Role = "a/b" }, `secret_store.role "a/b" is not 1 to 63 lower-case letters, digits and single hyphens between them, starting with a letter`},
		{func(c *storeconfig.Config) { c.TimeoutSeconds = 0 }, "secret_store.timeout_seconds must be between 1 and 60"},
		{func(c *storeconfig.Config) { c.TimeoutSeconds = -1 }, "secret_store.timeout_seconds must be between 1 and 60"},
		{func(c *storeconfig.Config) { c.TimeoutSeconds = 61 }, "secret_store.timeout_seconds must be between 1 and 60"},
	} {
		changed := good
		test.change(&changed)
		if err := changed.Validate(); err == nil || err.Error() != test.want {
			t.Errorf("Validate: %v\nwant %s", err, test.want)
		}
		if store, err := changed.Open("ags"); store != nil || err == nil || err.Error() != test.want {
			t.Errorf("Open: %v, %v\nwant %s", store, err, test.want)
		}
	}
}

func TestOpenRefusesFilesThatCannotServe(t *testing.T) {
	t.Parallel()

	block := func(kind string, content []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: content})
	}
	for _, test := range []struct {
		name   string
		change func(t *testing.T, c *storeconfig.Config)
		// want holds what the error starts with, before any path.
		want string
	}{
		{"no CA file", func(t *testing.T, c *storeconfig.Config) { remove(t, c.RootCAFile) }, "open secret_store.root_ca_file: "},
		{"no certificate file", func(t *testing.T, c *storeconfig.Config) { remove(t, c.ClientCertFile) }, "open secret_store.client_cert_file: "},
		{"no key file", func(t *testing.T, c *storeconfig.Config) { remove(t, c.ClientKeyFile) }, "open secret_store.client_key_file: "},
		{"a folder as the CA file", func(t *testing.T, c *storeconfig.Config) { c.RootCAFile = t.TempDir() }, "secret_store.root_ca_file "},
		{"a folder as the key file", func(t *testing.T, c *storeconfig.Config) { c.ClientKeyFile = t.TempDir() }, "secret_store.client_key_file "},
		{"a CA file without a certificate", func(t *testing.T, c *storeconfig.Config) { write(t, c.RootCAFile, []byte("text\n")) }, "secret_store.root_ca_file: holds no PEM certificate"},
		{"a CA file with a key", func(t *testing.T, c *storeconfig.Config) {
			add(t, c.RootCAFile, block("PRIVATE KEY", []byte("key")))
		}, `secret_store.root_ca_file: holds a PEM block of type "PRIVATE KEY"; it must hold certificates only`},
		{"a CA file with bytes that are no certificate", func(t *testing.T, c *storeconfig.Config) {
			add(t, c.RootCAFile, block("CERTIFICATE", []byte("none")))
		}, "secret_store.root_ca_file: holds a certificate that cannot be read: "},
		{"a CA file with a damaged block", func(t *testing.T, c *storeconfig.Config) {
			add(t, c.RootCAFile, []byte("-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"))
		}, "secret_store.root_ca_file: holds a damaged PEM block"},
		{"a CA file that is too long", func(t *testing.T, c *storeconfig.Config) {
			add(t, c.RootCAFile, bytes.Repeat([]byte("\n"), 1<<20))
		}, "secret_store.root_ca_file "},
		{"the key of another certificate", func(t *testing.T, c *storeconfig.Config) {
			write(t, c.ClientKeyFile, secretstoretest.NewLoginCertificate(t, "ags").Key)
		}, "secret_store.client_cert_file and client_key_file: "},
		{"a key file that everyone can read", func(t *testing.T, c *storeconfig.Config) { mode(t, c.ClientKeyFile, 0o604) }, "secret_store.client_key_file "},
		{"a key file that everyone can write", func(t *testing.T, c *storeconfig.Config) { mode(t, c.ClientKeyFile, 0o602) }, "secret_store.client_key_file "},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			login := secretstoretest.NewLoginCertificate(t, "ags")
			config := secretstoretest.WriteConfig(t, "https://127.0.0.1:8200", "ags", secretstoretest.NewServerCertificate(t), login)
			if _, err := config.Open("ags"); err != nil {
				t.Fatalf("the unchanged files: %v", err)
			}
			test.change(t, &config)
			store, err := config.Open("ags")
			if store != nil || err == nil || !strings.HasPrefix(err.Error(), test.want) {
				t.Fatalf("Open = %v, %v; want an error that starts with %q", store, err, test.want)
			}
			// The second line of the PEM text is the first of the key.
			if key := strings.Split(string(login.Key), "\n")[1]; strings.Contains(err.Error(), key) {
				t.Errorf("the error repeats the private key: %v", err)
			}
		})
	}
}

// Opening a named pipe waits until somebody writes into it. A start that hangs
// says nothing about why.
func TestOpenDoesNotWaitForANamedPipe(t *testing.T) {
	t.Parallel()

	for key, file := range map[string]func(*storeconfig.Config) *string{
		"root_ca_file":     func(c *storeconfig.Config) *string { return &c.RootCAFile },
		"client_cert_file": func(c *storeconfig.Config) *string { return &c.ClientCertFile },
		"client_key_file":  func(c *storeconfig.Config) *string { return &c.ClientKeyFile },
	} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			config := secretstoretest.WriteConfig(t, "https://127.0.0.1:8200", "ags", secretstoretest.NewServerCertificate(t), secretstoretest.NewLoginCertificate(t, "ags"))
			pipe := filepath.Join(t.TempDir(), "pipe")
			if err := syscall.Mkfifo(pipe, 0o600); err != nil {
				t.Fatal(err)
			}
			*file(&config) = pipe
			ended := make(chan error, 1)
			go func() {
				_, err := config.Open("ags")
				ended <- err
			}()
			select {
			case err := <-ended:
				if want := "secret_store." + key + " " + pipe + " is not a regular file"; err == nil || err.Error() != want {
					t.Errorf("Open: %v\nwant  %s", err, want)
				}
			case <-time.After(20 * time.Second):
				t.Error("Open still waits after 20 seconds")
			}
		})
	}
}

// A Remote Alpha service runs as a user of its own and reads files that root
// owns through its group.
func TestOpenTakesAKeyFileThatOnlyItsGroupCanRead(t *testing.T) {
	t.Parallel()

	config := secretstoretest.WriteConfig(t, "https://127.0.0.1:8200", "ags", secretstoretest.NewServerCertificate(t), secretstoretest.NewLoginCertificate(t, "ags"))
	mode(t, config.ClientKeyFile, 0o640)
	mode(t, config.ClientCertFile, 0o644)
	mode(t, config.RootCAFile, 0o644)
	if _, err := config.Open("ags"); err != nil {
		t.Fatal(err)
	}
}

func TestOpenTakesSeveralCAsAndTextAroundThem(t *testing.T) {
	t.Parallel()

	server := secretstoretest.NewServer(t, "ags")
	config := server.Config()
	ca, err := os.ReadFile(config.RootCAFile)
	if err != nil {
		t.Fatal(err)
	}
	config.RootCAFile = filepath.Join(t.TempDir(), "cas.pem")
	write(t, config.RootCAFile, bytes.Join([][]byte{[]byte("the old one\n"), secretstoretest.NewServerCertificate(t).CA, []byte("the new one\n"), ca}, nil))
	store, err := config.Open("ags")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(t.Context(), "nothing"); !errors.Is(err, secretstore.ErrNotFound) {
		t.Errorf("Read with the server's CA as the second of the file: %v", err)
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func add(t *testing.T, path string, data []byte) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, append(before, data...))
}

func mode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
