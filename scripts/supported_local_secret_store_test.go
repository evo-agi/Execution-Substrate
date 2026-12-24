package scripts_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"execution-substrate/internal/secretstore/storeconfig"
	"execution-substrate/internal/testports"
)

// proofStoreTool makes the Vault that keeps the signing keys of one
// supported-local proof.
const proofStoreTool = "scripts/internal/supported_local_secret_store.py"

// startProofStore runs the tool for the proof folder proof and stops the
// Vault it started, if any, at the end of the test.
func startProofStore(t *testing.T, proof string, port int) (string, error) {
	t.Helper()
	command := exec.Command("python3", "-I", repoPath(proofStoreTool), proof, strconv.Itoa(port))
	command.Dir = t.TempDir()
	output, err := command.CombinedOutput()
	if err == nil {
		stopProofStoreAtTheEnd(t, proof)
	}
	return string(output), err
}

func stopProofStoreAtTheEnd(t *testing.T, proof string) {
	t.Helper()
	pid := proofStoreProcess(t, proof)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
}

func proofStoreProcess(t *testing.T, proof string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(proof, "secret-store.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		t.Fatalf("secret-store.pid holds %q", data)
	}
	return pid
}

func needsVaultOnLinux(t *testing.T) {
	t.Helper()
	skipUnlessSupportedLocalHost(t)
	if _, err := exec.LookPath("vault"); err != nil {
		t.Skip("needs the vault binary on PATH (CI installs it)")
	}
}

// proofStoreSettings is what the tool writes for a service.
type proofStoreSettings struct {
	SecretStore storeconfig.Config `json:"secret_store"`
	SigningKeys []struct {
		Name         string `json:"name"`
		PublicKeyHex string `json:"public_key_hex"`
	} `json:"signing_keys"`
}

func readProofStoreSettings(t *testing.T, proof, service string) proofStoreSettings {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(proof, "secret-store", service+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var settings proofStoreSettings
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	return settings
}

// TestSupportedLocalSecretStoreSignsForItsServices uses the Vault of a proof
// the way AGS and EGS do: with the settings that the tool wrote, through the
// services' own client.
func TestSupportedLocalSecretStoreSignsForItsServices(t *testing.T) {
	needsVaultOnLinux(t)
	proof := t.TempDir()
	if output, err := startProofStore(t, proof, testports.Reserve(t, testports.Scripts)); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	message := []byte("a statement")
	keys := map[string]string{}
	for _, service := range []string{"ags", "egs"} {
		settings := readProofStoreSettings(t, proof, service)
		if len(settings.SigningKeys) != 1 {
			t.Fatalf("%s has the signing keys %+v, want one", service, settings.SigningKeys)
		}
		key := settings.SigningKeys[0]
		public, err := hex.DecodeString(key.PublicKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		if err := settings.SecretStore.Validate(); err != nil {
			t.Fatal(err)
		}
		store, err := settings.SecretStore.Open(service)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := store.Sign(context.Background(), key.Name, message)
		if err != nil || !ed25519.Verify(public, message, signature) {
			t.Errorf("%s cannot sign with %s: %v", service, key.Name, err)
		}
		for other := range keys {
			if _, err := store.Sign(context.Background(), other, message); err == nil {
				t.Errorf("%s can sign with %s, the key of another service", service, other)
			}
		}
		keys[key.Name] = key.PublicKeyHex
	}
	if len(keys) != 2 || keys["ags-signing-1"] == keys["egs-signing-1"] {
		t.Errorf("the services have the keys %v, want two different ones", keys)
	}
}

// TestSupportedLocalSecretStoreKeepsNothingThatOpensIt looks at what the tool
// leaves behind: other users cannot reach the login keys, and neither a token
// nor an unseal key is in a file or in its output.
func TestSupportedLocalSecretStoreKeepsNothingThatOpensIt(t *testing.T) {
	needsVaultOnLinux(t)
	proof := t.TempDir()
	output, err := startProofStore(t, proof, testports.Reserve(t, testports.Scripts))
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	if info, err := os.Lstat(filepath.Join(proof, "secret-store")); err != nil || info.Mode() != os.ModeDir|0o700 {
		t.Errorf("the folder with the login keys: %v %v, want a folder with mode 0700", info, err)
	}
	if info, err := os.Lstat(filepath.Join(proof, "logs", "secret-store.log")); err != nil || info.Mode() != 0o600 {
		t.Errorf("the log: %v %v, want a file with mode 0600", info, err)
	}
	texts := map[string]string{"the output": output}
	if err := filepath.Walk(proof, func(path string, info os.FileInfo, err error) error {
		if err != nil || !info.Mode().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		texts[path] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(texts[filepath.Join(proof, "logs", "secret-store.log")], `"path":"auth/token/revoke-self"`) {
		t.Error("the log does not show that the root token was revoked")
	}
	// Vault's tokens start with hvs., hvb. or hvr. An unseal key is 64 hex
	// digits or 44 characters of base64, and Vault calls it a key. What the
	// log has instead starts with hmac-.
	secret := regexp.MustCompile(`\bhv[sbr]\.[A-Za-z0-9_-]{8}|"keys(_base64)?":\s*\[\s*"[^h]|"key":\s*"[^h"]`)
	for place, text := range texts {
		if found := secret.FindString(text); found != "" {
			t.Errorf("%s holds what looks like a token or an unseal key: %.12s...", place, found)
		}
	}
}

// TestSupportedLocalSecretStoreRefusals: each run ends with one line that
// says why, and leaves no Vault running.
func TestSupportedLocalSecretStoreRefusals(t *testing.T) {
	needsVaultOnLinux(t)
	proof, port := t.TempDir(), testports.Reserve(t, testports.Scripts)
	if output, err := startProofStore(t, proof, port); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	first := readProofStoreSettings(t, proof, "ags")
	fresh := t.TempDir()
	for name, refusal := range map[string]struct {
		proof string
		want  string
	}{
		"the proof has a store already": {proof, proof + "/secret-store: File exists\n"},
		"the port is taken":             {fresh, "Vault ended with status 1. See " + fresh + "/logs/secret-store.log\n"},
	} {
		output, err := startProofStore(t, refusal.proof, port)
		if err == nil || !strings.HasSuffix(output, refusal.want) {
			t.Errorf("%s: %v, output %q; want a refusal that ends with %q", name, err, output, refusal.want)
		}
	}
	if err := syscall.Kill(proofStoreProcess(t, fresh), 0); err == nil {
		t.Error("the run that found the port taken left a process")
	}
	store, err := first.SecretStore.Open("ags")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Sign(context.Background(), first.SigningKeys[0].Name, []byte("a statement")); err != nil {
		t.Errorf("the refused runs harmed the first store: %v", err)
	}
	for _, arguments := range [][]string{{}, {proof}, {"proof", "8200"}, {proof, "0"}, {proof, "65536"}, {proof, "x"}, {proof, "8200", "x"}} {
		command := exec.Command("python3", append([]string{"-I", repoPath(proofStoreTool)}, arguments...)...)
		command.Dir = t.TempDir()
		if output, err := command.CombinedOutput(); command.ProcessState.ExitCode() != 2 || !strings.HasPrefix(string(output), "usage: ") {
			t.Errorf("arguments %q: %v, output %q; want exit status 2 and the usage", arguments, err, output)
		}
	}
}
