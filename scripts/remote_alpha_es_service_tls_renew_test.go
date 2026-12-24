package scripts_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type remoteAlphaESServiceTLSFixture struct {
	root       string
	localBin   string
	summary    string
	backupRoot string
	sentinel   string
	installLog string
	systemLog  string
	curlLog    string
	arsTLSDir  string
	agsTLSDir  string
	esTLSDir   string
	egsTLSDir  string
	arsConfig  string
	agsConfig  string
	esConfig   string
	egsConfig  string
}

func remoteAlphaESServiceTLSRenewScriptPath() string {
	return filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_es_service_tls_renew.sh")
}

func setupRemoteAlphaESServiceTLSFixture(t *testing.T, expired bool) *remoteAlphaESServiceTLSFixture {
	t.Helper()
	now := time.Now().UTC()
	notBefore := now.Add(-48 * time.Hour)
	notAfter := now.Add(30 * 24 * time.Hour)
	if expired {
		notBefore = now.Add(-96 * time.Hour)
		notAfter = now.Add(-24 * time.Hour)
	}

	root := t.TempDir()
	fixture := &remoteAlphaESServiceTLSFixture{
		root:       root,
		localBin:   filepath.Join(root, "bin"),
		summary:    filepath.Join(root, "summary", "es-service-tls-renew-summary.json"),
		backupRoot: filepath.Join(root, "backup"),
		sentinel:   filepath.Join(root, "backup-sentinel.txt"),
		installLog: filepath.Join(root, "install.log"),
		systemLog:  filepath.Join(root, "systemctl.log"),
		curlLog:    filepath.Join(root, "curl.log"),
		arsTLSDir:  filepath.Join(root, "etc", "execution-substrate", "ars-tls"),
		agsTLSDir:  filepath.Join(root, "etc", "execution-substrate", "tls"),
		esTLSDir:   filepath.Join(root, "etc", "execution-substrate", "es-tls"),
		egsTLSDir:  filepath.Join(root, "etc", "execution-substrate", "egs-tls"),
		arsConfig:  filepath.Join(root, "etc", "execution-substrate", "ars.json"),
		agsConfig:  filepath.Join(root, "etc", "execution-substrate", "ags.json"),
		esConfig:   filepath.Join(root, "etc", "execution-substrate", "es.json"),
		egsConfig:  filepath.Join(root, "etc", "execution-substrate", "egs.json"),
	}
	for _, dir := range []string{fixture.localBin, fixture.arsTLSDir, fixture.agsTLSDir, fixture.esTLSDir, fixture.egsTLSDir, filepath.Dir(fixture.arsConfig), filepath.Dir(fixture.summary), fixture.backupRoot} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	caCertPEM, caKey, caKeyPEM := remoteAlphaGenerateCA(t, notBefore, notAfter)
	writeFile(t, filepath.Join(fixture.arsTLSDir, "runtime-ca.pem"), caCertPEM, 0o640)
	writeFile(t, filepath.Join(fixture.agsTLSDir, "runtime-ca.pem"), caCertPEM, 0o640)
	writeFile(t, filepath.Join(fixture.esTLSDir, "artifact-registry-root-ca.pem"), caCertPEM, 0o640)

	serverCert, serverKey := remoteAlphaGenerateLeaf(t, caCertPEM, caKey, "server.artifact-registry.internal", x509.ExtKeyUsageServerAuth, notBefore, notAfter)
	writeFile(t, filepath.Join(fixture.arsTLSDir, "ars-server-cert.pem"), serverCert, 0o640)
	writeFile(t, filepath.Join(fixture.arsTLSDir, "ars-server-key.pem"), serverKey, 0o640)
	agsCert, agsKey := remoteAlphaGenerateLeaf(t, caCertPEM, caKey, "client.service.artifact-governance", x509.ExtKeyUsageClientAuth, notBefore, notAfter)
	writeFile(t, filepath.Join(fixture.agsTLSDir, "ags-client-cert.pem"), agsCert, 0o640)
	writeFile(t, filepath.Join(fixture.agsTLSDir, "ags-client-key.pem"), agsKey, 0o640)
	esCert, esKey := remoteAlphaGenerateLeaf(t, caCertPEM, caKey, "client.service.execution", x509.ExtKeyUsageClientAuth, notBefore, notAfter)
	writeFile(t, filepath.Join(fixture.esTLSDir, "artifact-registry-client-cert.pem"), esCert, 0o640)
	writeFile(t, filepath.Join(fixture.esTLSDir, "artifact-registry-client-key.pem"), esKey, 0o640)
	_ = caKeyPEM

	writeFile(t, fixture.arsConfig, []byte(fmt.Sprintf(`{"tls":{"client_ca_file":%q,"cert_file":%q,"key_file":%q}}`,
		filepath.Join(fixture.arsTLSDir, "runtime-ca.pem"),
		filepath.Join(fixture.arsTLSDir, "ars-server-cert.pem"),
		filepath.Join(fixture.arsTLSDir, "ars-server-key.pem"),
	)), 0o600)
	writeFile(t, fixture.agsConfig, []byte(fmt.Sprintf(`{"dependencies":{"artifact_registry":{"base_url":"https://127.0.0.1:8442","client_cert_file":%q,"client_key_file":%q,"root_ca_file":%q}},"tls":{"cert_file":%q,"key_file":%q}}`,
		filepath.Join(fixture.agsTLSDir, "ags-client-cert.pem"),
		filepath.Join(fixture.agsTLSDir, "ags-client-key.pem"),
		filepath.Join(fixture.agsTLSDir, "runtime-ca.pem"),
		filepath.Join(root, "etc", "execution-substrate", "tls", "ags-server-cert.pem"),
		filepath.Join(root, "etc", "execution-substrate", "tls", "ags-server-key.pem"),
	)), 0o600)
	writeFile(t, fixture.esConfig, []byte(fmt.Sprintf(`{"dependencies":{"artifact_registry":{"base_url":"https://127.0.0.1:8442","client_cert_file":%q,"client_key_file":%q,"root_ca_file":%q}},"tls":{"cert_file":%q,"key_file":%q}}`,
		filepath.Join(fixture.esTLSDir, "artifact-registry-client-cert.pem"),
		filepath.Join(fixture.esTLSDir, "artifact-registry-client-key.pem"),
		filepath.Join(fixture.esTLSDir, "artifact-registry-root-ca.pem"),
		filepath.Join(root, "etc", "execution-substrate", "es-tls", "es-server-cert.pem"),
		filepath.Join(root, "etc", "execution-substrate", "es-tls", "es-server-key.pem"),
	)), 0o600)
	writeFile(t, fixture.egsConfig, []byte(`{"tls":{"cert_file":"/non-covered/egs-cert.pem","key_file":"/non-covered/egs-key.pem","client_ca_file":"/non-covered/egs-ca.pem"}}`), 0o600)

	return fixture
}

func setupRemoteAlphaESGovernanceTLSFixture(t *testing.T, expired bool) *remoteAlphaESServiceTLSFixture {
	t.Helper()
	now := time.Now().UTC()
	notBefore := now.Add(-48 * time.Hour)
	notAfter := now.Add(30 * 24 * time.Hour)
	if expired {
		notBefore = now.Add(-96 * time.Hour)
		notAfter = now.Add(-24 * time.Hour)
	}

	root := t.TempDir()
	fixture := &remoteAlphaESServiceTLSFixture{
		root:       root,
		localBin:   filepath.Join(root, "bin"),
		summary:    filepath.Join(root, "summary", "es-governance-tls-renew-summary.json"),
		backupRoot: filepath.Join(root, "backup"),
		sentinel:   filepath.Join(root, "backup-sentinel.txt"),
		installLog: filepath.Join(root, "install.log"),
		systemLog:  filepath.Join(root, "systemctl.log"),
		curlLog:    filepath.Join(root, "curl.log"),
		arsTLSDir:  filepath.Join(root, "etc", "execution-substrate", "ars-tls"),
		agsTLSDir:  filepath.Join(root, "etc", "execution-substrate", "tls"),
		esTLSDir:   filepath.Join(root, "etc", "execution-substrate", "es-tls"),
		egsTLSDir:  filepath.Join(root, "etc", "execution-substrate", "egs-tls"),
		arsConfig:  filepath.Join(root, "etc", "execution-substrate", "ars.json"),
		agsConfig:  filepath.Join(root, "etc", "execution-substrate", "ags.json"),
		esConfig:   filepath.Join(root, "etc", "execution-substrate", "es.json"),
		egsConfig:  filepath.Join(root, "etc", "execution-substrate", "egs.json"),
	}
	for _, dir := range []string{fixture.localBin, fixture.arsTLSDir, fixture.agsTLSDir, fixture.esTLSDir, fixture.egsTLSDir, filepath.Dir(fixture.arsConfig), filepath.Dir(fixture.summary), fixture.backupRoot} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	caCertPEM, caKey, _ := remoteAlphaGenerateCA(t, notBefore, notAfter)
	writeFile(t, filepath.Join(fixture.egsTLSDir, "runtime-ca.pem"), caCertPEM, 0o640)
	writeFile(t, filepath.Join(fixture.esTLSDir, "execution-governance-root-ca.pem"), caCertPEM, 0o640)

	serverCert, serverKey := remoteAlphaGenerateLeaf(t, caCertPEM, caKey, "server.execution-governance.internal", x509.ExtKeyUsageServerAuth, notBefore, notAfter)
	writeFile(t, filepath.Join(fixture.egsTLSDir, "egs-server-cert.pem"), serverCert, 0o640)
	writeFile(t, filepath.Join(fixture.egsTLSDir, "egs-server-key.pem"), serverKey, 0o640)
	esCert, esKey := remoteAlphaGenerateLeaf(t, caCertPEM, caKey, "client.service.execution", x509.ExtKeyUsageClientAuth, notBefore, notAfter)
	writeFile(t, filepath.Join(fixture.esTLSDir, "execution-governance-client-cert.pem"), esCert, 0o640)
	writeFile(t, filepath.Join(fixture.esTLSDir, "execution-governance-client-key.pem"), esKey, 0o640)

	writeFile(t, fixture.arsConfig, []byte(fmt.Sprintf(`{"tls":{"client_ca_file":%q,"cert_file":%q,"key_file":%q}}`,
		filepath.Join(fixture.arsTLSDir, "runtime-ca.pem"),
		filepath.Join(fixture.arsTLSDir, "ars-server-cert.pem"),
		filepath.Join(fixture.arsTLSDir, "ars-server-key.pem"),
	)), 0o600)
	writeFile(t, fixture.agsConfig, []byte(fmt.Sprintf(`{"dependencies":{"artifact_registry":{"base_url":"https://127.0.0.1:8442","client_cert_file":%q,"client_key_file":%q,"root_ca_file":%q}},"tls":{"cert_file":%q,"key_file":%q,"client_ca_file":%q}}`,
		filepath.Join(fixture.agsTLSDir, "ags-client-cert.pem"),
		filepath.Join(fixture.agsTLSDir, "ags-client-key.pem"),
		filepath.Join(fixture.agsTLSDir, "runtime-ca.pem"),
		filepath.Join(fixture.agsTLSDir, "ags-server-cert.pem"),
		filepath.Join(fixture.agsTLSDir, "ags-server-key.pem"),
		filepath.Join(fixture.agsTLSDir, "server-client-ca.pem"),
	)), 0o600)
	writeFile(t, fixture.esConfig, []byte(fmt.Sprintf(`{"dependencies":{"artifact_registry":{"base_url":"https://127.0.0.1:8442","client_cert_file":%q,"client_key_file":%q,"root_ca_file":%q},"execution_governance":{"base_url":"https://127.0.0.1:8443","client_cert_file":%q,"client_key_file":%q,"root_ca_file":%q,"server_name":"server.execution-governance.internal"}},"tls":{"cert_file":%q,"key_file":%q,"client_ca_file":%q}}`,
		filepath.Join(fixture.esTLSDir, "artifact-registry-client-cert.pem"),
		filepath.Join(fixture.esTLSDir, "artifact-registry-client-key.pem"),
		filepath.Join(fixture.esTLSDir, "artifact-registry-root-ca.pem"),
		filepath.Join(fixture.esTLSDir, "execution-governance-client-cert.pem"),
		filepath.Join(fixture.esTLSDir, "execution-governance-client-key.pem"),
		filepath.Join(fixture.esTLSDir, "execution-governance-root-ca.pem"),
		filepath.Join(fixture.esTLSDir, "es-server-cert.pem"),
		filepath.Join(fixture.esTLSDir, "es-server-key.pem"),
		filepath.Join(fixture.esTLSDir, "server-client-ca.pem"),
	)), 0o600)
	writeFile(t, fixture.egsConfig, []byte(fmt.Sprintf(`{"tls":{"cert_file":%q,"key_file":%q,"client_ca_file":%q}}`,
		filepath.Join(fixture.egsTLSDir, "egs-server-cert.pem"),
		filepath.Join(fixture.egsTLSDir, "egs-server-key.pem"),
		filepath.Join(fixture.egsTLSDir, "runtime-ca.pem"),
	)), 0o600)

	return fixture
}

func (f *remoteAlphaESServiceTLSFixture) helperEnv(extra ...string) []string {
	env := append(os.Environ(),
		"REMOTE_ALPHA_TEST_ALLOW_NON_ROOT=1",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT="+f.backupRoot,
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH="+f.sentinel,
		"REMOTE_ALPHA_TEST_TIMESTAMP=20260525T030000Z",
		"remote_alpha_es_service_tls_renew_expected_ars_config_path="+f.arsConfig,
		"remote_alpha_es_service_tls_renew_expected_ags_config_path="+f.agsConfig,
		"remote_alpha_es_service_tls_renew_expected_es_config_path="+f.esConfig,
		"remote_alpha_es_service_tls_renew_expected_egs_config_path="+f.egsConfig,
		"remote_alpha_es_service_tls_renew_expected_ars_tls_dir="+f.arsTLSDir,
		"remote_alpha_es_service_tls_renew_expected_ags_tls_dir="+f.agsTLSDir,
		"remote_alpha_es_service_tls_renew_expected_es_tls_dir="+f.esTLSDir,
		"remote_alpha_es_service_tls_renew_expected_egs_tls_dir="+f.egsTLSDir,
	)
	env = append(env, extra...)
	return env
}

func runRemoteAlphaESServiceTLSRenew(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("/bin/bash", append([]string{remoteAlphaESServiceTLSRenewScriptPath()}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func TestRemoteAlphaESServiceTLSRenewPublicWrapperHeld(t *testing.T) {
	for _, args := range [][]string{
		{"--status"},
		{"--execute-renew"},
		{"--scope", "execution-governance", "--status"},
		{"--scope", "execution-governance", "--execute-renew"},
	} {
		output, err := runRemoteAlphaESServiceTLSRenew(t, os.Environ(), args...)
		if err == nil {
			t.Fatalf("held public wrapper unexpectedly succeeded for %q", args)
		}
		assertContainsAll(t, "held public wrapper", output, "renewal is held")
		assertContainsNone(t, "held public wrapper", output,
			"BEGIN PRIVATE KEY", "BEGIN CERTIFICATE", "remote_alpha_es_service_tls_renew_main")
	}
}

func remoteAlphaGenerateCA(t *testing.T, notBefore, notAfter time.Time) ([]byte, *rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Remote Alpha Internal Runtime Root CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, key, keyPEM
}

func remoteAlphaGenerateLeaf(t *testing.T, caPEM []byte, caKey *rsa.PrivateKey, commonName string, eku x509.ExtKeyUsage, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatalf("decode CA PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
		BasicConstraintsValid: true,
	}
	if eku == x509.ExtKeyUsageServerAuth {
		template.DNSNames = []string{commonName}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		template.DNSNames = []string{strings.TrimPrefix(commonName, "client.service.")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func writeFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read summary %s: %v", path, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("parse summary %s: %v", path, err)
	}
	return payload
}

func assertJSONPathEquals(t *testing.T, payload map[string]any, path string, expected any) {
	t.Helper()
	var current any = payload
	for _, part := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			t.Fatalf("json path %s reached non-object %#v", path, current)
		}
		current = object[part]
	}
	if fmt.Sprint(current) != fmt.Sprint(expected) {
		t.Fatalf("json path %s = %#v, want %#v", path, current, expected)
	}
}

func assertFileContainsNoSecrets(t *testing.T, path string) {
	t.Helper()
	text := mustRead(t, path)
	assertContainsNone(t, "secret-free file "+path, text,
		"-----BEGIN RSA PRIVATE KEY-----",
		"-----BEGIN PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----",
		"api_key",
		"vault_token",
		"root_token",
		"unseal_key",
	)
}

func runRemoteAlphaESServiceTLSRenewInternal(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	script := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_es_service_tls_renew.sh")
	cmd := exec.Command("/bin/bash", append([]string{
		"-c", `source "$1"; shift; remote_alpha_es_service_tls_renew_main "$@"`, "es-tls-renew-test", script,
	}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	if err == nil {
		return string(output), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run ES renew helper: %v\n%s", err, output)
	}
	return string(output), exitErr.ExitCode()
}

func remoteAlphaESRenewMinimalEnv(root string, extra ...string) []string {
	etc := filepath.Join(root, "etc")
	env := append(os.Environ(),
		"REMOTE_ALPHA_TEST_ALLOW_NON_ROOT=1",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT="+filepath.Join(root, "backup"),
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH="+filepath.Join(root, "sentinel"),
		"REMOTE_ALPHA_TEST_TIMESTAMP=20260525T030000Z",
		"remote_alpha_es_service_tls_renew_expected_ars_config_path="+filepath.Join(etc, "ars.json"),
		"remote_alpha_es_service_tls_renew_expected_ags_config_path="+filepath.Join(etc, "ags.json"),
		"remote_alpha_es_service_tls_renew_expected_es_config_path="+filepath.Join(etc, "es.json"),
		"remote_alpha_es_service_tls_renew_expected_egs_config_path="+filepath.Join(etc, "egs.json"),
		"remote_alpha_es_service_tls_renew_expected_ars_tls_dir="+filepath.Join(etc, "ars-tls"),
		"remote_alpha_es_service_tls_renew_expected_ags_tls_dir="+filepath.Join(etc, "tls"),
		"remote_alpha_es_service_tls_renew_expected_es_tls_dir="+filepath.Join(etc, "es-tls"),
		"remote_alpha_es_service_tls_renew_expected_egs_tls_dir="+filepath.Join(etc, "egs-tls"))
	return append(env, extra...)
}

func assertRemoteAlphaESRenewTopologyRefused(t *testing.T, f *remoteAlphaESServiceTLSFixture, backups int, want string) {
	t.Helper()
	for _, path := range []string{f.sentinel, f.installLog, f.systemLog, f.curlLog} {
		assertPathAbsent(t, path)
	}
	if entries, err := os.ReadDir(f.backupRoot); err != nil || len(entries) != backups {
		t.Fatalf("backup root %s: entries=%v err=%v", f.backupRoot, entries, err)
	}
	if got := strings.Count(mustRead(t, f.summary), want); got != 2 {
		t.Fatalf("blocker %q appears %d times in summary, want twice: %s", want, got, mustRead(t, f.summary))
	}
}

func TestRemoteAlphaESServiceTLSRenewInternalRefusesArgumentsBeforeContact(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	summary := filepath.Join(root, "summary.json")
	bin := filepath.Join(root, "bin")
	writeFile(t, filepath.Join(bin, "id"), []byte("#!/bin/sh\nprintf '%s\\n' 1000\n"), 0o755)
	baseEnv := remoteAlphaESRenewMinimalEnv(root, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, row := range []struct {
		name        string
		args        []string
		noRootAllow bool
		code        int
		text        string
	}{
		{"secret-like option", []string{"--private-key", "dummy"}, false, 2, "remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"forbidden apply flag", []string{"--apply"}, false, 2,
			"remote alpha ES service TLS renewal forbids --apply; this helper is bounded to ARS/AGS/ES internal TLS status or renewal only"},
		{"unsupported scope", []string{"--scope", "other"}, false, 2, "unsupported --scope: other"},
		{"empty scope value", []string{"--scope", ""}, false, 2, "--scope requires a value"},
		{"scope given a flag", []string{"--scope", "--status"}, false, 2, "--scope requires a value"},
		{"empty summary path", []string{"--summary-path", ""}, false, 2, "--summary-path requires a value"},
		{"equals-form option", []string{"--summary-path=/tmp/x"}, false, 2,
			"remote alpha ES service TLS renewal does not accept equals-form options: --summary-path=/tmp/x"},
		{"unknown option", []string{"--bogus"}, false, 2, "unknown argument: --bogus"},
		{"positional argument", []string{"plain"}, false, 2, "unexpected positional argument: plain"},
		{"non-root without override", []string{"--status", "--summary-path", summary}, true, 1,
			"remote alpha ES service TLS renewal must run as root; use sudo scripts/remote_alpha_es_service_tls_renew.sh"},
	} {
		t.Run(row.name, func(t *testing.T) {
			_ = os.Remove(summary)
			env := baseEnv
			if row.noRootAllow {
				env = remoteAlphaEnvWithout(baseEnv, "REMOTE_ALPHA_TEST_ALLOW_NON_ROOT")
			}
			output, code := runRemoteAlphaESServiceTLSRenewInternal(t, env, row.args...)
			assertRemoteAlphaRefusalOnce(t, row.name, output, code, row.code, row.text)
			if _, err := os.Stat(summary); !os.IsNotExist(err) {
				t.Fatalf("%s: summary written before refusal: %v", row.name, err)
			}
		})
	}
	for _, row := range []struct {
		name string
		bin  []string
		want string
	}{
		{"missing python3", []string{"id", "dirname"}, "python3 is required"},
		{"missing openssl", []string{"id", "python3", "dirname"}, "openssl is required"},
	} {
		t.Run(row.name, func(t *testing.T) {
			path := filepath.Join(root, row.name+".json")
			env := remoteAlphaEnvWithout(remoteAlphaESRenewMinimalEnv(root), "PATH")
			env = append(env, "PATH="+remoteAlphaCommandBin(t, row.bin...))
			output, code := runRemoteAlphaESServiceTLSRenewInternal(t, env, "--status", "--summary-path", path)
			assertRemoteAlphaRefusalOnce(t, row.name, output, code, 1, row.want)
			assertPathAbsent(t, path)
			assertPathAbsent(t, filepath.Join(root, "backup"))
		})
	}
	t.Run("status leaves backup root alone", func(t *testing.T) {
		base := remoteAlphaEnvWithout(remoteAlphaESRenewMinimalEnv(root), "REMOTE_ALPHA_TEST_BACKUP_ROOT")
		missing := filepath.Join(root, "status-missing-backup")
		env := append(append([]string{}, base...), "REMOTE_ALPHA_TEST_BACKUP_ROOT="+missing)
		path := filepath.Join(root, "status-backup.json")
		output, code := runRemoteAlphaESServiceTLSRenewInternal(t, env, "--status", "--summary-path", path)
		if code != 1 {
			t.Fatalf("status with missing backup root: exit %d\n%s", code, output)
		}
		assertPathAbsent(t, missing)
		existing := filepath.Join(root, "status-existing-backup")
		writeFile(t, filepath.Join(existing, "marker.txt"), []byte("keep\n"), 0o600)
		envExisting := append(append([]string{}, base...), "REMOTE_ALPHA_TEST_BACKUP_ROOT="+existing)
		pathExisting := filepath.Join(root, "status-existing.json")
		output, code = runRemoteAlphaESServiceTLSRenewInternal(t, envExisting, "--status", "--summary-path", pathExisting)
		if code != 1 {
			t.Fatalf("status with existing backup root: exit %d\n%s", code, output)
		}
		if entries, err := os.ReadDir(existing); err != nil || len(entries) != 1 || entries[0].Name() != "marker.txt" {
			t.Fatalf("status wrote into backup root: entries=%v err=%v", entries, err)
		}
		assertJSONPathEquals(t, readJSONMap(t, pathExisting), "mode.non_mutating", true)
	})
	t.Run("check-only matches status and help touches nothing", func(t *testing.T) {
		statusPath := filepath.Join(root, "es-status.json")
		checkPath := filepath.Join(root, "es-check.json")
		statusOut, statusCode := runRemoteAlphaESServiceTLSRenewInternal(t, remoteAlphaESRenewMinimalEnv(root), "--status", "--summary-path", statusPath)
		checkOut, checkCode := runRemoteAlphaESServiceTLSRenewInternal(t, remoteAlphaESRenewMinimalEnv(root), "--check-only", "--summary-path", checkPath)
		if statusCode != 1 || checkCode != 1 {
			t.Fatalf("status/check-only codes %d/%d\n%s\n%s", statusCode, checkCode, statusOut, checkOut)
		}
		statusSummary := readJSONMap(t, statusPath)
		checkSummary := readJSONMap(t, checkPath)
		for _, key := range []string{"mode", "scope", "schema_version", "result"} {
			if fmt.Sprint(statusSummary[key]) != fmt.Sprint(checkSummary[key]) {
				t.Fatalf("check-only differs from status in %s", key)
			}
		}
		before, _ := os.ReadDir(root)
		helpPath := filepath.Join(root, "es-help.json")
		helpOut, helpCode := runRemoteAlphaESServiceTLSRenewInternal(t, remoteAlphaESRenewMinimalEnv(root), "--help", "--summary-path", helpPath)
		if helpCode != 0 {
			t.Fatalf("ES help exit %d\n%s", helpCode, helpOut)
		}
		assertContainsAll(t, "ES help", helpOut, "Usage:", "--scope artifact-registry|execution-governance", "--check-only", "--execute-renew")
		after, _ := os.ReadDir(root)
		if len(before) != len(after) {
			t.Fatalf("ES help touched the fixture root: %d entries before, %d after", len(before), len(after))
		}
	})
}

func TestRemoteAlphaESServiceTLSRenewInternalReportsStatusVerdicts(t *testing.T) {
	t.Parallel()
	f := setupRemoteAlphaESServiceTLSFixture(t, true)
	keyPath := filepath.Join(f.arsTLSDir, "ars-server-key.pem")
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	writeFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(otherKey)}), 0o640)
	caPath := filepath.Join(f.agsTLSDir, "runtime-ca.pem")
	now := time.Now().UTC()
	otherCA, _, _ := remoteAlphaGenerateCA(t, now.Add(-48*time.Hour), now.Add(30*24*time.Hour))
	writeFile(t, caPath, otherCA, 0o640)
	output, code := runRemoteAlphaESServiceTLSRenewInternal(t, f.helperEnv(), "--status", "--summary-path", f.summary)
	if code != 1 {
		t.Fatalf("corrupt status: exit %d\n%s", code, output)
	}
	assertContainsAll(t, "status verdict", mustRead(t, f.summary),
		"certificate ars_server status=fail", "key pair ars_server does not match",
		"verification ars_server_cert_against_ags_root_ca failed", `"non_mutating": true`,
	)
	assertContainsNone(t, "status output", output, "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE")
	assertFileContainsNoSecrets(t, f.summary)
	_ = os.Remove(f.summary)
	markerPath := filepath.Join(f.root, "hvs.abcdefghijklmnopqrstuvwxyz", "egs.json")
	output, code = runRemoteAlphaESServiceTLSRenewInternal(t,
		f.helperEnv("remote_alpha_es_service_tls_renew_expected_egs_config_path="+markerPath), "--status", "--summary-path", f.summary)
	assertRemoteAlphaRefusalOnce(t, "secret-like summary", output, code, 1, "summary redaction failure: secret-like material detected")
	if _, err := os.Stat(f.summary); !os.IsNotExist(err) {
		t.Fatalf("summary with secret-like material was written: %v", err)
	}
}

func writeRemoteAlphaESRenewStandin(t *testing.T, f *remoteAlphaESServiceTLSFixture) {
	t.Helper()
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatalf("look up mktemp: %v", err)
	}
	script := fmt.Sprintf(`#!/bin/sh
set -u
case "$(basename "$0")" in
mktemp) if [ "$#" -eq 1 ]; then exec %s -d "$REMOTE_ALPHA_TEST_TMP_ROOT/run-XXXXXX"; fi; exec %s "$@" ;;
install)
  dir=; owner=; group=; mode=
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -d) dir=1; shift;; -o) owner=$2; shift 2;; -g) group=$2; shift 2;;
      -m) mode=$2; shift 2;; --) shift;; *) break;;
    esac
  done
  if [ -n "$dir" ]; then mkdir -p "$1"; echo "dir $owner $group $mode $1" >> %s; exit 0; fi
  src=$1; dest=$2; [ -s "$REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH" ] || exit 64; [ ! -e "$(dirname "$src")/runtime-ca-key.pem" ] || exit 66
  mkdir -p "$(dirname "$dest")"; cp "$src" "$dest"; echo "file $owner $group $mode $dest" >> %s ;;
systemctl) echo "$*" >> %s; [ -z "${FAKE_SYSTEMCTL_FAIL_SERVICE:-}" ] || [ "$1" != restart ] || [ "$2" != "$FAKE_SYSTEMCTL_FAIL_SERVICE" ] || exit 1; exit 0 ;;
curl) echo "$*" >> %s; if [ -n "${FAKE_CURL_FAIL_MATCH:-}" ]; then case "$*" in *"$FAKE_CURL_FAIL_MATCH"*) echo fail >&2; exit 22;; esac; fi; printf '{}' ;;
esac
`, realMktemp, realMktemp, f.installLog, f.installLog, f.systemLog, f.curlLog)
	writeExecutable(t, f.localBin, "standin", script)
	for _, name := range []string{"install", "systemctl", "curl", "mktemp"} {
		if err := os.Symlink("standin", filepath.Join(f.localBin, name)); err != nil {
			t.Fatalf("symlink stand-in %s: %v", name, err)
		}
	}
}

func TestRemoteAlphaESServiceTLSRenewInternalRenewsArtifactRegistry(t *testing.T) {
	t.Parallel()
	f := setupRemoteAlphaESServiceTLSFixture(t, true)
	writeRemoteAlphaESRenewStandin(t, f)
	tmpRoot := filepath.Join(f.root, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o755); err != nil {
		t.Fatalf("mkdir tmpRoot: %v", err)
	}
	output, code := runRemoteAlphaESServiceTLSRenewInternal(t, f.helperEnv(
		"PATH="+f.localBin+string(os.PathListSeparator)+os.Getenv("PATH"), "REMOTE_ALPHA_TEST_TMP_ROOT="+tmpRoot),
		"--execute-renew", "--summary-path", f.summary)
	if code != 0 {
		t.Fatalf("artifact renewal: exit %d\n%s\ninstall=%s\nsystem=%s\ncurl=%s",
			code, output, readIfExists(f.installLog), readIfExists(f.systemLog), readIfExists(f.curlLog))
	}
	assertContainsAll(t, "artifact renewal output", output, f.summary)
	assertContainsNone(t, "artifact renewal output", output, "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE")
	assertFileContainsNoSecrets(t, f.summary)
	summary := readJSONMap(t, f.summary)
	assertContainsAll(t, "artifact summary", mustRead(t, f.summary), `"ok": true`, `"execute_renew": true`, `"status": "created"`,
		`"private_key_material_in_summary": false`, `"service_restarts":`, `"mtls_probes":`)
	backupDir := strings.TrimSpace(mustRead(t, f.sentinel))
	assertJSONPathEquals(t, summary, "backup.path", backupDir)
	for _, dir := range []string{backupDir, filepath.Join(backupDir, "material")} {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %v err=%v, want 0700", dir, info, err)
		}
	}
	for _, raw := range summary["backup"].(map[string]any)["items"].([]any) {
		item := raw.(map[string]any)
		if strings.HasSuffix(fmt.Sprint(item["path"]), "-key.pem") && (item["private_key"] != true || item["sha256"] != nil) {
			t.Fatalf("backup summary exposes a private key digest: %#v", item)
		}
	}
	for _, path := range []string{filepath.Join(f.arsTLSDir, "ars-server-key.pem"), filepath.Join(f.esTLSDir, "artifact-registry-client-key.pem")} {
		if _, err := os.Stat(filepath.Join(backupDir, "material", strings.TrimPrefix(path, "/"))); err != nil {
			t.Fatalf("backup missing %s: %v", path, err)
		}
	}
	assertContainsAll(t, "artifact install policy", mustRead(t, f.installLog),
		"dir root ags 0710 "+f.agsTLSDir,
		"file root es 0640 "+filepath.Join(f.esTLSDir, "artifact-registry-client-cert.pem"),
		"file root ars 0640 "+filepath.Join(f.arsTLSDir, "ars-server-key.pem"))
	assertContainsAll(t, "artifact restart set", mustRead(t, f.systemLog), "restart ars.service", "restart ags.service", "restart es.service")
	assertContainsNone(t, "artifact restart set", mustRead(t, f.systemLog), "egs.service", "vault.service", "nomad.service")
	assertContainsAll(t, "artifact probes", mustRead(t, f.curlLog),
		"--resolve server.artifact-registry.internal:8442:127.0.0.1",
		"--cert "+filepath.Join(f.agsTLSDir, "ags-client-cert.pem"),
		"--key "+filepath.Join(f.agsTLSDir, "ags-client-key.pem"),
		"--cert "+filepath.Join(f.esTLSDir, "artifact-registry-client-cert.pem"),
		"https://server.artifact-registry.internal:8442/health")
	now := time.Now().UTC()
	for _, raw := range summary["certificates"].([]any) {
		record := raw.(map[string]any)
		notAfter, err := time.Parse(time.RFC3339, record["not_after"].(string))
		if err != nil || notAfter.Before(now.Add(85*24*time.Hour)) || notAfter.After(now.Add(95*24*time.Hour)) {
			t.Fatalf("renewed certificate %v has not_after %v (err %v), want about 90 days", record["label"], record["not_after"], err)
		}
	}
}

func TestRemoteAlphaESServiceTLSRenewInternalGovernanceRenewal(t *testing.T) {
	t.Parallel()
	gov := setupRemoteAlphaESGovernanceTLSFixture(t, true)
	writeRemoteAlphaESRenewStandin(t, gov)
	tmpRoot := filepath.Join(gov.root, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o755); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	output, code := runRemoteAlphaESServiceTLSRenewInternal(t, gov.helperEnv(
		"PATH="+gov.localBin+string(os.PathListSeparator)+os.Getenv("PATH"), "REMOTE_ALPHA_TEST_TMP_ROOT="+tmpRoot),
		"--scope", "execution-governance", "--execute-renew", "--summary-path", gov.summary)
	if code != 0 {
		t.Fatalf("governance renewal: exit %d\n%s\ninstall=%s\nsystem=%s\ncurl=%s",
			code, output, readIfExists(gov.installLog), readIfExists(gov.systemLog), readIfExists(gov.curlLog))
	}
	summary := readJSONMap(t, gov.summary)
	assertJSONPathEquals(t, summary, "scope.name", "execution-governance")
	assertJSONPathEquals(t, summary, "schema_version", "execution-substrate.remote-alpha.es-governance-tls-renew-summary.v1")
	assertJSONPathEquals(t, summary, "result.status", "pass")
	assertJSONPathEquals(t, summary, "service_restarts.es_service_active.status", "pass")
	assertContainsAll(t, "governance install policy", mustRead(t, gov.installLog),
		"dir root egs 0710 "+gov.egsTLSDir,
		"file root es 0640 "+filepath.Join(gov.esTLSDir, "execution-governance-client-key.pem"))
	systemLog := mustRead(t, gov.systemLog)
	assertContainsAll(t, "governance restart set", systemLog, "restart egs.service", "restart es.service", "is-active --quiet es.service")
	assertContainsNone(t, "governance restart set", systemLog, "ars.service", "ags.service", "vault.service", "nomad.service")
	assertContainsAll(t, "governance probe", mustRead(t, gov.curlLog),
		"https://server.execution-governance.internal:8443/v1/trust-model", "execution-governance-client-cert.pem")
	covered := filepath.Join(gov.esTLSDir, "execution-governance-client-cert.pem")
	wantAGS := "AGS execution_governance dependency material is out of scope for P0t"
	wantES := "es.tls.cert_file uses a path covered by ES governance renewal: " + covered
	wantDep := "ags.dependencies.artifact_registry.client_cert_file uses a path covered by ES governance renewal: " + covered
	reset := func() {
		for _, path := range []string{gov.summary, gov.sentinel, gov.installLog, gov.systemLog, gov.curlLog} {
			_ = os.Remove(path)
		}
	}
	rows := []struct{ name, path, old, new, want string }{
		{"out-of-scope AGS dependency", gov.agsConfig, `"dependencies":{`,
			`"dependencies":{"execution_governance":{"base_url":"https://127.0.0.1:8443"},`, wantAGS},
		{"covered ES governance tls path", gov.esConfig, filepath.Join(gov.esTLSDir, "es-server-cert.pem"), covered, wantES},
		{"covered ES governance dependency path", gov.agsConfig, filepath.Join(gov.agsTLSDir, "ags-client-cert.pem"), covered, wantDep},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			reset()
			original := mustRead(t, row.path)
			writeFile(t, row.path, []byte(strings.Replace(original, row.old, row.new, 1)), 0o600)
			defer writeFile(t, row.path, []byte(original), 0o600)
			env := gov.helperEnv("PATH="+gov.localBin+string(os.PathListSeparator)+os.Getenv("PATH"), "REMOTE_ALPHA_TEST_TMP_ROOT="+tmpRoot)
			output, code := runRemoteAlphaESServiceTLSRenewInternal(t, env, "--scope", "execution-governance", "--execute-renew", "--summary-path", gov.summary)
			if code != 1 {
				t.Fatalf("%s: exit %d\n%s", row.name, code, output)
			}
			assertRemoteAlphaESRenewTopologyRefused(t, gov, 1, row.want)
		})
	}
}

func TestRemoteAlphaESServiceTLSRenewInternalRefusesTopologyAndFailedSteps(t *testing.T) {
	t.Parallel()
	f := setupRemoteAlphaESServiceTLSFixture(t, true)
	writeRemoteAlphaESRenewStandin(t, f)
	tmpRoot := filepath.Join(f.root, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o755); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	reset := func() {
		for _, path := range []string{f.summary, f.sentinel, f.installLog, f.systemLog, f.curlLog} {
			_ = os.Remove(path)
		}
	}
	runExecute := func(extra ...string) (string, int) {
		reset()
		env := append(f.helperEnv("PATH="+f.localBin+string(os.PathListSeparator)+os.Getenv("PATH"), "REMOTE_ALPHA_TEST_TMP_ROOT="+tmpRoot), extra...)
		return runRemoteAlphaESServiceTLSRenewInternal(t, env, "--execute-renew", "--summary-path", f.summary)
	}
	agsConfig := mustRead(t, f.agsConfig)
	writeFile(t, f.agsConfig, []byte(strings.Replace(agsConfig, "https://127.0.0.1:8442", "https://example.com:8442", 1)), 0o600)
	output, code := runExecute()
	if code != 1 {
		t.Fatalf("topology refusal: exit %d\n%s", code, output)
	}
	for _, path := range []string{f.sentinel, f.installLog, f.systemLog, f.curlLog} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("topology refusal touched %s: %v", path, err)
		}
	}
	assertContainsAll(t, "topology refusal summary", mustRead(t, f.summary), "outside the bounded loopback ARS route")
	writeFile(t, f.agsConfig, []byte(agsConfig), 0o600)
	covered := filepath.Join(f.esTLSDir, "artifact-registry-client-cert.pem")
	wantPort := "ags.dependencies.artifact_registry.base_url is outside the bounded loopback ARS route: https://127.0.0.1:8443"
	wantCovered := "es.tls.cert_file uses a path covered by ARS dependency renewal: " + covered
	rows := []struct{ name, path, old, new, want string }{
		{"wrong port", f.agsConfig, "https://127.0.0.1:8442", "https://127.0.0.1:8443", wantPort},
		{"covered tls path", f.esConfig, filepath.Join(f.esTLSDir, "es-server-cert.pem"), covered, wantCovered},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			original := mustRead(t, row.path)
			writeFile(t, row.path, []byte(strings.Replace(original, row.old, row.new, 1)), 0o600)
			defer writeFile(t, row.path, []byte(original), 0o600)
			output, code := runExecute()
			if code != 1 {
				t.Fatalf("%s: exit %d\n%s", row.name, code, output)
			}
			assertRemoteAlphaESRenewTopologyRefused(t, f, 0, row.want)
		})
	}
	output, code = runExecute("FAKE_SYSTEMCTL_FAIL_SERVICE=ags.service", "FAKE_CURL_FAIL_MATCH=ags-client-cert.pem")
	if code != 1 {
		t.Fatalf("restart and probe failure: exit %d\n%s", code, output)
	}
	assertJSONPathEquals(t, readJSONMap(t, f.summary), "service_restarts.status", "fail")
	assertJSONPathEquals(t, readJSONMap(t, f.summary), "mtls_probes.status", "fail")
	assertJSONPathEquals(t, readJSONMap(t, f.summary), "result.status", "fail")
	assertContainsAll(t, "failure blockers", mustRead(t, f.summary), "service restart set did not pass", "post-renew mTLS probes did not pass")
}
