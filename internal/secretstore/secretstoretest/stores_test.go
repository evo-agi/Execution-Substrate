package secretstoretest_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"execution-substrate/internal/secretstore"
	"execution-substrate/internal/secretstore/secretstoretest"
	"execution-substrate/internal/testports"
)

// The store in memory and the stand-in for Vault pass the same tests as a
// real Vault, so a test of a service that runs against one of them runs
// against what the service meets on a host.

func TestStoreInMemory(t *testing.T) {
	t.Parallel()

	secretstoretest.RunStoreTests(t, func(t *testing.T) secretstoretest.Fixture {
		memory := secretstoretest.NewMemory()
		return fixtureOf(memory, memory)
	})
}

func TestVaultClientAgainstTheStandIn(t *testing.T) {
	t.Parallel()

	secretstoretest.RunStoreTests(t, func(t *testing.T) secretstoretest.Fixture {
		server := secretstoretest.NewServer(t, "ags")
		store, err := server.Config().Open("ags")
		if err != nil {
			t.Fatal(err)
		}
		return fixtureOf(store, server.Memory)
	})
}

// fixtureOf is the fixture of a store that a Memory is behind. Another
// service has a Memory of its own, so nothing has to be done for one.
func fixtureOf(store secretstore.Store, memory *secretstoretest.Memory) secretstoretest.Fixture {
	return secretstoretest.Fixture{
		Store:              store,
		PutSecret:          func(_ *testing.T, name, secret string) { memory.PutSecret(name, secret) },
		PutSecretOfAnother: func(*testing.T, string, string) {},
		AddSigningKey:      func(_ *testing.T, name string) ed25519.PublicKey { return memory.AddSigningKey(name) },
		AddKeyOfAnother:    func(*testing.T, string) {},
		Close:              func(*testing.T) { memory.SetAvailable(false) },
		Open:               func(*testing.T) { memory.SetAvailable(true) },
	}
}

func TestVaultClientAgainstARealVault(t *testing.T) {
	t.Parallel()

	v := startVault(t)
	fixtures := 0
	secretstoretest.RunStoreTests(t, func(t *testing.T) secretstoretest.Fixture {
		fixtures++
		return v.fixture(t, fmt.Sprintf("service-%d", fixtures))
	})
}

// What only a real Vault can show: how the client takes keys and logins that
// the setup of Vault got wrong, or that somebody changed in Vault.
func TestVaultClientRefusesAWrongSetupOfARealVault(t *testing.T) {
	t.Parallel()

	v := startVault(t)
	f := v.fixture(t, "ags")
	public := f.AddSigningKey(t, "signing-1")
	message := []byte("message")

	t.Run("a login certificate of another service", func(t *testing.T) {
		config := secretstoretest.WriteConfig(t, v.address, "ags", v.certificate, secretstoretest.NewLoginCertificate(t, "ags"))
		store, err := config.Open("ags")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Sign(t.Context(), "signing-1", message); !errors.Is(err, secretstore.ErrRefused) || !strings.Contains(err.Error(), "does not accept the login certificate") {
			t.Fatalf("Sign with a certificate of the right name from another CA: %v, want a refused login", err)
		}
	})
	t.Run("a key that the policy names and Vault does not have", func(t *testing.T) {
		v.allow(t, "ags", "signing-2")
		if _, err := f.Store.Sign(t.Context(), "signing-2", message); err == nil || err.Error() != `Vault has no ed25519 key "signing-2" to sign with; make it with the Vault setup` {
			t.Fatalf("Sign: %v", err)
		}
	})
	t.Run("a key of another type", func(t *testing.T) {
		for i, kind := range []string{"ecdsa-p256", "aes256-gcm96"} {
			key := fmt.Sprintf("signing-%d", i+3)
			v.call(t, http.MethodPost, "transit/keys/"+key, map[string]any{"type": kind})
			v.allow(t, "ags", key)
			if _, err := f.Store.Sign(t.Context(), key, message); err == nil || !strings.Contains(err.Error(), "Vault has no ed25519 key") {
				t.Fatalf("Sign with a key of type %s: %v", kind, err)
			}
		}
	})
	t.Run("a key that was rotated in place", func(t *testing.T) {
		signer, err := secretstore.NewSigner(f.Store, "signing-1", public)
		if err != nil {
			t.Fatal(err)
		}
		if err := signer.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		v.call(t, http.MethodPost, "transit/keys/signing-1/rotate", nil)
		if signature, err := signer.Sign(t.Context(), message); err == nil || signature != nil || !strings.Contains(err.Error(), "does not verify under the configured public key") {
			t.Fatalf("Sign after the rotation = %x, %v; want a refusal", signature, err)
		}
	})
	t.Run("a role with another kind of token", func(t *testing.T) {
		for role, wrong := range map[string]struct {
			change map[string]any
			want   string
		}{
			"stored":     {map[string]any{"token_type": "default"}, "does not give out batch tokens that live 1 to 60 seconds"},
			"long-lived": {map[string]any{"token_ttl": "61s"}, "does not give out batch tokens that live 1 to 60 seconds"},
			"more-power": {map[string]any{"token_no_default_policy": false}, `gives out tokens with Vault's policy "default"`},
		} {
			f := v.fixture(t, role)
			f.PutSecret(t, "token", "value")
			if _, err := f.Store.Read(t.Context(), "token"); err != nil {
				t.Fatalf("%s: before the change: %v", role, err)
			}
			v.call(t, http.MethodPost, "auth/cert/certs/"+role, wrong.change)
			if _, err := f.Store.Read(t.Context(), "token"); err == nil || err.Error() != `Vault's role "`+role+`" `+wrong.want+"; run the Vault setup again" {
				t.Errorf("%s: Read: %v", role, err)
			}
		}
	})
	t.Run("a secret without its value", func(t *testing.T) {
		v.call(t, http.MethodPost, "secrets/data/ags/empty", map[string]any{"data": map[string]string{"other": "text"}})
		if _, err := f.Store.Read(t.Context(), "empty"); err == nil || errors.Is(err, secretstore.ErrNotFound) || !strings.Contains(err.Error(), "is 0 bytes") {
			t.Fatalf("Read: %v", err)
		}
	})
	t.Run("a deleted secret", func(t *testing.T) {
		f.PutSecret(t, "deleted", "value")
		v.call(t, http.MethodDelete, "secrets/data/ags/deleted", nil)
		if _, err := f.Store.Read(t.Context(), "deleted"); !errors.Is(err, secretstore.ErrNotFound) {
			t.Fatalf("Read: %v, want ErrNotFound", err)
		}
	})
}

// realVault is a Vault server as a host runs it, with raft storage and TLS
// and not in dev mode, set up the way the contract says in section 6.
type realVault struct {
	address     string
	certificate secretstoretest.Certificate
	client      *http.Client
	rootToken   string
	unsealKey   string
	keys        map[string][]string
}

func startVault(t *testing.T) *realVault {
	t.Helper()
	binary, err := exec.LookPath("vault")
	if err != nil {
		t.Skip("needs the vault binary on PATH (CI installs it)")
	}
	folder := t.TempDir()
	certificate := secretstoretest.NewServerCertificate(t)
	for name, data := range map[string][]byte{"server.pem": certificate.Certificate, "server-key.pem": certificate.Key} {
		if err := os.WriteFile(filepath.Join(folder, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(folder, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	port, clusterPort := testports.Reserve(t, testports.SecretStores), testports.Reserve(t, testports.SecretStores)
	address := fmt.Sprintf("https://127.0.0.1:%d", port)
	config := fmt.Sprintf(`disable_mlock = true
storage "raft" {
  path    = %q
  node_id = "test"
}
listener "tcp" {
  address         = "127.0.0.1:%d"
  cluster_address = "127.0.0.1:%d"
  tls_cert_file   = %q
  tls_key_file    = %q
  tls_min_version = "tls13"
}
api_addr     = %q
cluster_addr = "https://127.0.0.1:%d"
`, filepath.Join(folder, "data"), port, clusterPort, filepath.Join(folder, "server.pem"), filepath.Join(folder, "server-key.pem"), address, clusterPort)
	configPath := filepath.Join(folder, "vault.hcl")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(folder, "vault.log"))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary, "server", "-config="+configPath)
	command.Env = []string{"HOME=" + folder, "PATH=/usr/bin:/bin"}
	command.Stdout, command.Stderr = logFile, logFile
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
		_ = logFile.Close()
		if t.Failed() {
			if log, err := os.ReadFile(logFile.Name()); err == nil {
				t.Logf("Vault's log:\n%s", log)
			}
		}
	})

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certificate.CA)
	v := &realVault{
		address:     address,
		certificate: certificate,
		// The first start of a store on a loaded machine takes many seconds.
		client: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}},
		keys:   map[string][]string{},
	}
	v.waitFor(t, "sys/seal-status")
	answer := v.call(t, http.MethodPut, "sys/init", map[string]any{"secret_shares": 1, "secret_threshold": 1})
	v.unsealKey = answer["keys_base64"].([]any)[0].(string)
	v.rootToken = answer["root_token"].(string)
	v.unseal(t)
	v.call(t, http.MethodPost, "sys/auth/cert", map[string]any{"type": "cert"})
	v.call(t, http.MethodPost, "sys/mounts/transit", map[string]any{"type": "transit"})
	v.call(t, http.MethodPost, "sys/mounts/secrets", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	v.waitFor(t, "secrets/config")
	return v
}

func (v *realVault) unseal(t *testing.T) {
	t.Helper()
	v.call(t, http.MethodPut, "sys/unseal", map[string]any{"key": v.unsealKey})
	v.waitFor(t, "sys/health")
}

// request sends one request with the root token and returns the status and the
// decoded answer.
func (v *realVault) request(method, path string, body any) (int, map[string]any, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequest(method, v.address+"/v1/"+path, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("X-Vault-Token", v.rootToken)
	response, err := v.client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return 0, nil, err
	}
	answer := map[string]any{}
	if len(data) > 0 {
		err = json.Unmarshal(data, &answer)
	}
	return response.StatusCode, answer, err
}

func (v *realVault) call(t *testing.T, method, path string, body any) map[string]any {
	t.Helper()
	status, answer, err := v.request(method, path, body)
	if err != nil || status/100 != 2 {
		t.Fatalf("%s %s: HTTP %d, %v, %v", method, path, status, answer["errors"], err)
	}
	return answer
}

// waitFor waits until a GET of path answers 200.
func (v *realVault) waitFor(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		status, answer, err := v.request(http.MethodGet, path, nil)
		if status == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Vault does not answer %s: HTTP %d, %v, %v", path, status, answer, err)
		}
	}
}

// allow lets role sign with one more key.
func (v *realVault) allow(t *testing.T, role, key string) {
	t.Helper()
	v.keys[role] = append(v.keys[role], key)
	v.writePolicy(t, role)
}

func (v *realVault) writePolicy(t *testing.T, role string) {
	t.Helper()
	var policy strings.Builder
	fmt.Fprintf(&policy, "path \"secrets/data/%s/*\" { capabilities = [\"read\"] }\n", role)
	for _, key := range v.keys[role] {
		fmt.Fprintf(&policy, "path \"transit/sign/%s\" { capabilities = [\"update\"] }\n", key)
	}
	v.call(t, http.MethodPut, "sys/policies/acl/"+role, map[string]any{"policy": policy.String()})
}

// fixture sets role up in the running Vault. Those of other tests stay in it,
// so each test takes a role of its own.
func (v *realVault) fixture(t *testing.T, role string) secretstoretest.Fixture {
	t.Helper()
	login := secretstoretest.NewLoginCertificate(t, role)
	v.writePolicy(t, role)
	v.call(t, http.MethodPost, "auth/cert/certs/"+role, map[string]any{
		"certificate":             string(login.CA),
		"allowed_uri_sans":        secretstoretest.LoginURI(role),
		"token_policies":          role,
		"token_no_default_policy": true,
		"token_type":              "batch",
		"token_ttl":               "60s",
		"token_bound_cidrs":       "127.0.0.1/32",
	})
	store, err := secretstoretest.WriteConfig(t, v.address, role, v.certificate, login).Open(role)
	if err != nil {
		t.Fatal(err)
	}
	put := func(t *testing.T, role, name, secret string) {
		t.Helper()
		v.call(t, http.MethodPost, "secrets/data/"+role+"/"+name, map[string]any{"data": map[string]string{"value": secret}})
	}
	addKey := func(t *testing.T, name string) ed25519.PublicKey {
		t.Helper()
		// A key that another fixture made stays as it is, and is shared.
		answer := v.call(t, http.MethodPost, "transit/keys/"+name, map[string]any{"type": "ed25519"})
		encoded := answer["data"].(map[string]any)["keys"].(map[string]any)["1"].(map[string]any)["public_key"].(string)
		public, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return public
	}
	return secretstoretest.Fixture{
		Store:              store,
		PutSecret:          func(t *testing.T, name, secret string) { put(t, role, name, secret) },
		PutSecretOfAnother: func(t *testing.T, name, secret string) { put(t, "another-"+role, name, secret) },
		AddSigningKey: func(t *testing.T, name string) ed25519.PublicKey {
			public := addKey(t, name)
			v.allow(t, role, name)
			return public
		},
		AddKeyOfAnother: func(t *testing.T, name string) { addKey(t, name) },
		Close:           func(t *testing.T) { v.call(t, http.MethodPut, "sys/seal", nil) },
		Open:            func(t *testing.T) { v.unseal(t) },
	}
}

// A service's request must not hang longer than its caller waits, whatever
// the store does.
func TestVaultClientStopsWaitingWithItsCaller(t *testing.T) {
	t.Parallel()

	server := secretstoretest.NewServer(t, "es")
	store, err := server.Config().Open("es")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	if _, err := store.Read(ctx, "token"); !errors.Is(err, secretstore.ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Read: %v", err)
	}
}
