package storeconfig_test

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"execution-substrate/internal/secretstore/secretstoretest"
	"execution-substrate/internal/secretstore/storeconfig"
)

func SecretStoreRulesBaseConfig(t *testing.T) storeconfig.Config {
	t.Helper()
	return secretstoretest.WriteConfig(t, "https://127.0.0.1:8200", "ags", secretstoretest.NewServerCertificate(t), secretstoretest.NewLoginCertificate(t, "ags"))
}

func SecretStoreRulesWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func SecretStoreRulesKeyLine(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[1]) == "" {
		t.Fatalf("%s does not hold a PEM body", path)
	}
	return strings.TrimSpace(lines[1])
}

func SecretStoreRulesOpenRefusal(t *testing.T, config storeconfig.Config, leaks ...string) {
	t.Helper()
	store, err := config.Open("ags")
	if store != nil {
		t.Errorf("Open returned a store, want a refusal")
	}
	if err == nil {
		t.Fatal("Open returned no error")
	}
	text := fmt.Sprintf("%+v", err)
	t.Logf("Open refusal: %s", text)
	if strings.ContainsAny(text, "\r\n") {
		t.Errorf("the refusal is not one line: %q", text)
	}
	for _, leak := range leaks {
		if leak != "" && strings.Contains(text, leak) {
			t.Errorf("the refusal repeats the secret or token %q: %q", leak, text)
		}
	}
}

func TestSecretStoreRulesPrivateKeyClosedToOtherUsersBits(t *testing.T) {
	t.Parallel()

	for name, mode := range map[string]os.FileMode{
		"SecretStoreRulesOthersRead":    0o604,
		"SecretStoreRulesOthersWrite":   0o602,
		"SecretStoreRulesOthersExecute": 0o601,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := SecretStoreRulesBaseConfig(t)
			keySecret := SecretStoreRulesKeyLine(t, config.ClientKeyFile)
			if _, err := config.Open("ags"); err != nil {
				t.Fatalf("Open with the unchanged files: %v", err)
			}
			if err := os.Chmod(config.ClientKeyFile, mode); err != nil {
				t.Fatal(err)
			}
			SecretStoreRulesOpenRefusal(t, config, keySecret, "hvb.made-up-token")
		})
	}
}

func TestSecretStoreRulesRootCAFileAtThePEMSizeBoundIsAccepted(t *testing.T) {
	t.Parallel()

	const bound = 1 << 20
	config := SecretStoreRulesBaseConfig(t)
	ca, err := os.ReadFile(config.RootCAFile)
	if err != nil {
		t.Fatal(err)
	}
	padded := append(append([]byte(nil), ca...), bytes.Repeat([]byte(" "), bound-len(ca))...)
	if len(padded) != bound {
		t.Fatalf("the padded CA file is %d bytes, want %d", len(padded), bound)
	}
	SecretStoreRulesWriteFile(t, config.RootCAFile, padded)
	store, err := config.Open("ags")
	if err != nil {
		t.Fatalf("Open with a %d-byte root CA file: %v", len(padded), err)
	}
	if store == nil {
		t.Fatal("Open returned no store")
	}
}

func TestSecretStoreRulesDamagedNonCertificatePEMBlockIsRefused(t *testing.T) {
	t.Parallel()

	config := SecretStoreRulesBaseConfig(t)
	keySecret := SecretStoreRulesKeyLine(t, config.ClientKeyFile)
	if _, err := config.Open("ags"); err != nil {
		t.Fatalf("Open with the unchanged files: %v", err)
	}
	ca, err := os.ReadFile(config.RootCAFile)
	if err != nil {
		t.Fatal(err)
	}
	damaged := []byte("-----BEGIN PRIVATE KEY-----\n!\n-----END PRIVATE KEY-----\n")
	SecretStoreRulesWriteFile(t, config.RootCAFile, append(ca, damaged...))
	SecretStoreRulesOpenRefusal(t, config, keySecret, "hvb.made-up-token")
}

func TestSecretStoreRulesUnterminatedPEMBlockIsRefused(t *testing.T) {
	t.Parallel()

	config := SecretStoreRulesBaseConfig(t)
	keySecret := SecretStoreRulesKeyLine(t, config.ClientKeyFile)
	if _, err := config.Open("ags"); err != nil {
		t.Fatalf("Open with the unchanged files: %v", err)
	}
	ca, err := os.ReadFile(config.RootCAFile)
	if err != nil {
		t.Fatal(err)
	}
	damaged := []byte("-----BEGIN CERTIFICATE-----\n")
	SecretStoreRulesWriteFile(t, config.RootCAFile, append(ca, damaged...))
	SecretStoreRulesOpenRefusal(t, config, keySecret, "hvb.made-up-token")
}

func SecretStoreRulesCountOpenFiles(t *testing.T) int {
	t.Helper()
	folder, err := os.Open("/dev/fd")
	if err == nil {
		names, readErr := folder.Readdirnames(-1)
		closeErr := folder.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("counting open files: read %v, close %v", readErr, closeErr)
		}
		return len(names)
	}
	entries, procErr := os.ReadDir("/proc/self/fd")
	if procErr != nil {
		t.Skipf("cannot count open files: /dev/fd: %v; /proc/self/fd: %v", err, procErr)
	}
	return len(entries)
}

// Not parallel: it counts the process's open files.
func TestSecretStoreRulesOpenClosesTheFilesItReads(t *testing.T) {
	config := SecretStoreRulesBaseConfig(t)
	before := SecretStoreRulesCountOpenFiles(t)
	for range 50 {
		if _, err := config.Open("ags"); err != nil {
			t.Fatalf("Open: %v", err)
		}
	}
	after := SecretStoreRulesCountOpenFiles(t)
	if after > before+2 {
		t.Errorf("50 Opens left %d open files (before %d, after %d), want the files closed", after-before, before, after)
	}
}
