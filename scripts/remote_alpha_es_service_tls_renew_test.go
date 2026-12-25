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

type remoteAlphaESCertSpec struct {
	commonName string
	dns        []string
	ips        []string
	uris       []string
	eku        []x509.ExtKeyUsage
	keyUsage   x509.KeyUsage
	isCA       bool
}

type remoteAlphaESInstallSpec struct {
	kind  string
	path  string
	owner string
	group string
	mode  string
	cert  *remoteAlphaESCertSpec
}

func assertRemoteAlphaLinesExactly(t *testing.T, label, path string, want []string) {
	t.Helper()
	got := []string{}
	if text, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(text)) != "" {
		got = strings.Split(strings.TrimSpace(string(text)), "\n")
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s = %#v, want %#v", label, got, want)
	}
}

func remoteAlphaESReadOldFiles(t *testing.T, specs []remoteAlphaESInstallSpec) map[string][]byte {
	t.Helper()
	old := map[string][]byte{}
	for _, spec := range specs {
		if spec.kind != "file" {
			continue
		}
		data, err := os.ReadFile(spec.path)
		if err != nil {
			t.Fatalf("read old %s: %v", spec.path, err)
		}
		old[spec.path] = data
	}
	return old
}

func assertRemoteAlphaESFilesUnchanged(t *testing.T, specs []remoteAlphaESInstallSpec, old map[string][]byte) {
	t.Helper()
	for _, spec := range specs {
		if spec.kind != "file" {
			continue
		}
		current, err := os.ReadFile(spec.path)
		if err != nil {
			t.Fatalf("read %s: %v", spec.path, err)
		}
		if string(current) != string(old[spec.path]) {
			t.Fatalf("%s changed", spec.path)
		}
	}
}

func assertRemoteAlphaESCert(t *testing.T, label string, pemBytes []byte, spec remoteAlphaESCertSpec) {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s: no certificate PEM", label)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("%s: parse certificate: %v", label, err)
	}
	if cert.Subject.CommonName != spec.commonName {
		t.Fatalf("%s: CN = %q, want %q", label, cert.Subject.CommonName, spec.commonName)
	}
	if fmt.Sprint(cert.DNSNames) != fmt.Sprint(spec.dns) {
		t.Fatalf("%s: DNSNames = %#v, want %#v", label, cert.DNSNames, spec.dns)
	}
	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	if fmt.Sprint(ips) != fmt.Sprint(spec.ips) {
		t.Fatalf("%s: IPAddresses = %#v, want %#v", label, ips, spec.ips)
	}
	uris := make([]string, 0, len(cert.URIs))
	for _, uri := range cert.URIs {
		uris = append(uris, uri.String())
	}
	if fmt.Sprint(uris) != fmt.Sprint(spec.uris) {
		t.Fatalf("%s: URIs = %#v, want %#v", label, uris, spec.uris)
	}
	if fmt.Sprint(cert.ExtKeyUsage) != fmt.Sprint(spec.eku) {
		t.Fatalf("%s: ExtKeyUsage = %#v, want %#v", label, cert.ExtKeyUsage, spec.eku)
	}
	if cert.KeyUsage != spec.keyUsage {
		t.Fatalf("%s: KeyUsage = %v, want %v", label, cert.KeyUsage, spec.keyUsage)
	}
	if cert.IsCA != spec.isCA {
		t.Fatalf("%s: IsCA = %v, want %v", label, cert.IsCA, spec.isCA)
	}
	if spec.isCA {
		for _, row := range []struct{ name, oid string }{
			{"basic constraints", "2.5.29.19"},
			{"key usage", "2.5.29.15"},
		} {
			critical, found := remoteAlphaESCriticalExtension(cert, row.oid)
			if !found {
				t.Fatalf("%s: %s extension is missing", label, row.name)
			}
			if !critical {
				t.Fatalf("%s: %s extension is not critical", label, row.name)
			}
		}
	}
	now := time.Now().UTC()
	if cert.NotAfter.Before(now.Add(85*24*time.Hour)) || cert.NotAfter.After(now.Add(95*24*time.Hour)) {
		t.Fatalf("%s: NotAfter = %v, want 85 to 95 days from now", label, cert.NotAfter)
	}
}

func remoteAlphaESCriticalExtension(cert *x509.Certificate, oid string) (bool, bool) {
	for _, ext := range cert.Extensions {
		if ext.Id.String() == oid {
			return ext.Critical, true
		}
	}
	return false, false
}

func assertRemoteAlphaESCaExtensions(t *testing.T, label string, pemBytes []byte, commonName string) {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s: no certificate PEM", label)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("%s: parse certificate: %v", label, err)
	}
	if cert.Subject.CommonName != commonName {
		t.Fatalf("%s: CN = %q, want %q", label, cert.Subject.CommonName, commonName)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		t.Fatalf("%s: basic constraints do not mark it as a CA", label)
	}
	if cert.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Fatalf("%s: KeyUsage = %v, want keyCertSign and cRLSign only", label, cert.KeyUsage)
	}
	basicCritical, basicFound := remoteAlphaESCriticalExtension(cert, "2.5.29.19")
	if !basicFound {
		t.Fatalf("%s: basic constraints extension is missing", label)
	}
	if !basicCritical {
		t.Fatalf("%s: basic constraints extension is not critical", label)
	}
	keyCritical, keyFound := remoteAlphaESCriticalExtension(cert, "2.5.29.15")
	if !keyFound {
		t.Fatalf("%s: key usage extension is missing", label)
	}
	if !keyCritical {
		t.Fatalf("%s: key usage extension is not critical", label)
	}
	now := time.Now().UTC()
	if cert.NotAfter.Before(now.Add(85*24*time.Hour)) || cert.NotAfter.After(now.Add(95*24*time.Hour)) {
		t.Fatalf("%s: NotAfter = %v, want 85 to 95 days from now", label, cert.NotAfter)
	}
}

func assertRemoteAlphaESInstalled(t *testing.T, specs []remoteAlphaESInstallSpec, old map[string][]byte, installLog, backupDir string) {
	t.Helper()
	wantLog := make([]string, 0, len(specs))
	for _, spec := range specs {
		wantLog = append(wantLog, fmt.Sprintf("%s %s %s %s %s", spec.kind, spec.owner, spec.group, spec.mode, spec.path))
	}
	assertRemoteAlphaLinesExactly(t, "install log", installLog, wantLog)
	for _, spec := range specs {
		if spec.kind != "file" {
			continue
		}
		oldBytes := old[spec.path]
		current, err := os.ReadFile(spec.path)
		if err != nil {
			t.Fatalf("read new %s: %v", spec.path, err)
		}
		if string(current) == string(oldBytes) {
			t.Fatalf("%s bytes did not change", spec.path)
		}
		backupPath := filepath.Join(backupDir, "material", strings.TrimPrefix(spec.path, "/"))
		backed, err := os.ReadFile(backupPath)
		if err != nil {
			t.Fatalf("read backup %s: %v", spec.path, err)
		}
		if string(backed) != string(oldBytes) {
			t.Fatalf("backup %s does not hold the old bytes", spec.path)
		}
		if spec.cert != nil {
			assertRemoteAlphaESCert(t, spec.path, current, *spec.cert)
		}
	}
}

func assertRemoteAlphaNoPrivateKeyBelow(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "PRIVATE KEY") {
			t.Fatalf("private key material below %s: %s", root, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}

func remoteAlphaESArtifactSystemctlCalls() []string {
	return []string{"restart ars.service", "restart ags.service", "restart es.service"}
}

func remoteAlphaESArtifactCurlCalls(f *remoteAlphaESServiceTLSFixture) []string {
	prefix := "--fail-with-body --silent --show-error --resolve server.artifact-registry.internal:8442:127.0.0.1"
	return []string{
		prefix + " --cacert " + filepath.Join(f.agsTLSDir, "runtime-ca.pem") +
			" --cert " + filepath.Join(f.agsTLSDir, "ags-client-cert.pem") +
			" --key " + filepath.Join(f.agsTLSDir, "ags-client-key.pem") +
			" https://server.artifact-registry.internal:8442/health",
		prefix + " --cacert " + filepath.Join(f.esTLSDir, "artifact-registry-root-ca.pem") +
			" --cert " + filepath.Join(f.esTLSDir, "artifact-registry-client-cert.pem") +
			" --key " + filepath.Join(f.esTLSDir, "artifact-registry-client-key.pem") +
			" https://server.artifact-registry.internal:8442/health",
	}
}

func remoteAlphaESGovernanceSystemctlCalls() []string {
	return []string{"restart egs.service", "restart es.service", "is-active --quiet es.service"}
}

func remoteAlphaESGovernanceCurlCalls(f *remoteAlphaESServiceTLSFixture) []string {
	return []string{
		"--fail-with-body --silent --show-error --resolve server.execution-governance.internal:8443:127.0.0.1" +
			" --cacert " + filepath.Join(f.esTLSDir, "execution-governance-root-ca.pem") +
			" --cert " + filepath.Join(f.esTLSDir, "execution-governance-client-cert.pem") +
			" --key " + filepath.Join(f.esTLSDir, "execution-governance-client-key.pem") +
			" https://server.execution-governance.internal:8443/v1/trust-model",
	}
}

func assertRemoteAlphaESRestarts(t *testing.T, summary map[string]any, overall string, want map[string]string, active string) {
	t.Helper()
	restarts := summary["service_restarts"].(map[string]any)
	assertJSONPathEquals(t, restarts, "status", overall)
	got := map[string]string{}
	for _, raw := range restarts["services"].([]any) {
		item := raw.(map[string]any)
		got[fmt.Sprint(item["service"])] = fmt.Sprint(item["status"])
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("restart statuses = %v, want %v", got, want)
	}
	if active != "" {
		activeRecord, ok := restarts["es_service_active"].(map[string]any)
		if !ok {
			t.Fatalf("restart summary has no es_service_active: %#v", restarts)
		}
		assertJSONPathEquals(t, activeRecord, "service", "es.service")
		assertJSONPathEquals(t, activeRecord, "status", active)
	}
}

func assertRemoteAlphaESProbes(t *testing.T, summary map[string]any, overall string, want map[string]string) {
	t.Helper()
	probes := summary["mtls_probes"].(map[string]any)
	assertJSONPathEquals(t, probes, "status", overall)
	got := map[string]string{}
	for _, raw := range probes["items"].([]any) {
		item := raw.(map[string]any)
		got[fmt.Sprint(item["label"])] = fmt.Sprint(item["status"])
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("probe statuses = %v, want %v", got, want)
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
		{"secret-like root-token", []string{"--root-token=value-not-to-print"}, false, 2,
			"remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"secret-like unseal-key", []string{"--unseal-key=value-not-to-print"}, false, 2,
			"remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"secret-like client-token", []string{"--client-token=value-not-to-print"}, false, 2,
			"remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"secret-like vault-token", []string{"--vault-token=value-not-to-print"}, false, 2,
			"remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"secret-like api-key", []string{"--api-key=value-not-to-print"}, false, 2, "remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"secret-like jwt-svid", []string{"--jwt-svid=value-not-to-print"}, false, 2,
			"remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"secret-like private-key", []string{"--private-key=value-not-to-print"}, false, 2,
			"remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"secret-like password", []string{"--password=value-not-to-print"}, false, 2,
			"remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
		{"secret-like secret", []string{"--secret=value-not-to-print"}, false, 2, "remote alpha ES service TLS renewal does not accept secret-like CLI arguments"},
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
			assertContainsNone(t, row.name, output, "value-not-to-print")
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
	t.Run("default mode reads only", func(t *testing.T) {
		path := filepath.Join(root, "es-default-mode.json")
		output, code := runRemoteAlphaESServiceTLSRenewInternal(t, remoteAlphaESRenewMinimalEnv(root), "--summary-path", path)
		if code != 1 {
			t.Fatalf("default mode status: exit %d\n%s", code, output)
		}
		summary := readJSONMap(t, path)
		assertJSONPathEquals(t, summary, "mode.name", "status")
		assertJSONPathEquals(t, summary, "mode.non_mutating", true)
		assertPathAbsent(t, filepath.Join(root, "backup"))
	})
}

func TestRemoteAlphaESServiceTLSRenewInternalRefusesMissingRenewCommands(t *testing.T) {
	t.Parallel()
	for _, missing := range []string{"install", "systemctl", "curl"} {
		missing := missing
		t.Run(missing, func(t *testing.T) {
			t.Parallel()
			f := setupRemoteAlphaESServiceTLSFixture(t, true)
			specs := remoteAlphaESArtifactInstallSpecs(f)
			old := remoteAlphaESReadOldFiles(t, specs)
			bin := remoteAlphaCommandBin(t, "id", "python3", "openssl", "dirname", "mktemp", "rm")
			for _, name := range []string{"install", "systemctl", "curl"} {
				if name == missing {
					continue
				}
				writeFile(t, filepath.Join(bin, name), []byte("#!/bin/sh\nexit 0\n"), 0o755)
			}
			env := remoteAlphaEnvWithout(f.helperEnv(), "PATH")
			env = append(env, "PATH="+bin)
			output, code := runRemoteAlphaESServiceTLSRenewInternal(t,
				env, "--execute-renew", "--summary-path", f.summary)
			assertRemoteAlphaRefusalOnce(t, missing, output, code, 1, missing+" is required")
			assertPathAbsent(t, f.summary)
			assertPathAbsent(t, f.sentinel)
			assertPathAbsent(t, f.installLog)
			assertPathAbsent(t, f.systemLog)
			assertPathAbsent(t, f.curlLog)
			if entries, err := os.ReadDir(f.backupRoot); err != nil || len(entries) != 0 {
				t.Fatalf("missing %s wrote backup root: entries=%v err=%v", missing, entries, err)
			}
			assertRemoteAlphaESFilesUnchanged(t, specs, old)
		})
	}
}

func TestRemoteAlphaESServiceTLSRenewInternalRefusesWorldWritableBackupParent(t *testing.T) {
	t.Parallel()
	f := setupRemoteAlphaESServiceTLSFixture(t, true)
	writeRemoteAlphaESRenewStandin(t, f)
	tmpRoot := filepath.Join(f.root, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o755); err != nil {
		t.Fatalf("mkdir tmpRoot: %v", err)
	}
	if err := os.Chmod(tmpRoot, 0o755); err != nil {
		t.Fatalf("chmod tmpRoot: %v", err)
	}
	specs := remoteAlphaESArtifactInstallSpecs(f)
	old := remoteAlphaESReadOldFiles(t, specs)
	parent := filepath.Join(f.root, "public-parent")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatalf("mkdir parent: %v", err)
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatalf("chmod parent: %v", err)
	}
	backupRoot := filepath.Join(parent, "backup")
	env := remoteAlphaEnvWithout(f.helperEnv(
		"PATH="+f.localBin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"REMOTE_ALPHA_TEST_TMP_ROOT="+tmpRoot,
	), "REMOTE_ALPHA_TEST_BACKUP_ROOT")
	env = append(env, "REMOTE_ALPHA_TEST_BACKUP_ROOT="+backupRoot)
	output, code := runRemoteAlphaESServiceTLSRenewInternal(t,
		env, "--execute-renew", "--summary-path", f.summary)
	assertRemoteAlphaRefusalOnce(t, "world-writable backup parent", output, code, 1,
		"remote alpha output folder:")
	assertContainsAll(t, "world-writable backup parent", output,
		"can be written by its group or others")
	assertPathAbsent(t, f.summary)
	assertPathAbsent(t, f.sentinel)
	assertPathAbsent(t, f.installLog)
	assertPathAbsent(t, f.systemLog)
	assertPathAbsent(t, f.curlLog)
	assertPathAbsent(t, backupRoot)
	if entries, err := os.ReadDir(tmpRoot); err != nil || len(entries) != 0 {
		t.Fatalf("refused renewal created temporary entries: entries=%v err=%v", entries, err)
	}
	assertRemoteAlphaESFilesUnchanged(t, specs, old)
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
	for _, row := range []struct {
		name   string
		marker string
	}{
		{"private key heading", "-----BEGIN RSA PRIVATE KEY-----"},
		{"vault token", "hvs.abcdefghijklmnopqrstuvwxyz"},
		{"vault batch token", "hvb.abcdefghijklmnopqrstuvwxyz"},
		{"older vault token", "s.abcdefghijklmnopqrstuvwxyz"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtYWRlLXVwIn0.c2lnbmF0dXJlLW1hZGUtVXA"},
	} {
		t.Run(row.name, func(t *testing.T) {
			_ = os.Remove(f.summary)
			markerPath := filepath.Join(f.root, row.marker, "egs.json")
			output, code := runRemoteAlphaESServiceTLSRenewInternal(t,
				f.helperEnv("remote_alpha_es_service_tls_renew_expected_egs_config_path="+markerPath),
				"--status", "--summary-path", f.summary)
			assertRemoteAlphaRefusalOnce(t, "secret-like summary", output, code, 1,
				"summary redaction failure: secret-like material detected")
			assertContainsNone(t, "secret-like summary output", output, row.marker)
			if _, err := os.Stat(f.summary); !os.IsNotExist(err) {
				t.Fatalf("summary with secret-like material was written: %v", err)
			}
		})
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
mktemp)
  if [ "$#" -eq 1 ]; then
    exec %s -d "$REMOTE_ALPHA_TEST_TMP_ROOT/run-XXXXXX"
  fi
  exec %s "$@"
  ;;
install)
  dir=
  owner=
  group=
  mode=
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -d)
        dir=1
        shift
        ;;
      -o)
        owner=$2
        shift 2
        ;;
      -g)
        group=$2
        shift 2
        ;;
      -m)
        mode=$2
        shift 2
        ;;
      --)
        shift
        ;;
      *)
        break
        ;;
    esac
  done
  if [ -n "$dir" ]; then
    mkdir -p "$1"
    echo "dir $owner $group $mode $1" >> %s
    exit 0
  fi
  src=$1
  dest=$2
  folder=$(dirname "$src")
  above=$(dirname "$folder")
  python_code='import os,stat,sys; raise SystemExit(0 if all(os.stat(p).st_mode & stat.S_IXOTH for p in sys.argv[1:]) else 1)'
  if python3 -c "$python_code" "$folder" "$above"; then
    echo "install refuses source whose folder and parent are enterable by others: $folder" >&2
    exit 65
  fi
  [ -s "$REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH" ] || exit 64
  [ ! -e "${folder}/runtime-ca-key.pem" ] || exit 66
  mkdir -p "$(dirname "$dest")"
  cp "$src" "$dest"
  echo "file $owner $group $mode $dest" >> %s
  ;;
systemctl)
  echo "$*" >> %s
  if [ -n "${FAKE_SYSTEMCTL_ES_INACTIVE:-}" ] && [ "$1" = "is-active" ]; then
    exit 3
  fi
  if [ -n "${FAKE_SYSTEMCTL_FAIL_SERVICE:-}" ] && [ "$1" = "restart" ] && [ "$2" = "${FAKE_SYSTEMCTL_FAIL_SERVICE}" ]; then
    exit 1
  fi
  exit 0
  ;;
curl)
  echo "$*" >> %s
  if [ -n "${FAKE_CURL_FAIL_MATCH:-}" ]; then
    case "$*" in
      *"$FAKE_CURL_FAIL_MATCH"*)
        echo fail >&2
        exit 22
        ;;
    esac
  fi
  printf '{}'
  ;;
esac
`, realMktemp, realMktemp, f.installLog, f.installLog, f.systemLog, f.curlLog)
	writeExecutable(t, f.localBin, "standin", script)
	for _, name := range []string{"install", "systemctl", "curl", "mktemp"} {
		if err := os.Symlink("standin", filepath.Join(f.localBin, name)); err != nil {
			t.Fatalf("symlink stand-in %s: %v", name, err)
		}
	}
}

func remoteAlphaESRenewTmpRoot(t *testing.T, f *remoteAlphaESServiceTLSFixture) string {
	t.Helper()
	tmpRoot := filepath.Join(f.root, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o755); err != nil {
		t.Fatalf("mkdir tmpRoot: %v", err)
	}
	if err := os.Chmod(tmpRoot, 0o755); err != nil {
		t.Fatalf("chmod tmpRoot: %v", err)
	}
	return tmpRoot
}

func writeRemoteAlphaESRenewTamperedCAOpenSSL(t *testing.T, f *remoteAlphaESServiceTLSFixture, configPath string, corrupt bool) {
	t.Helper()
	realOpenSSL, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("look up openssl: %v", err)
	}
	corruptFlag := "no"
	if corrupt {
		corruptFlag = "yes"
	}
	script := fmt.Sprintf(`#!/bin/bash
if [ "$1" = "req" ]; then
  is_x509=0
  for arg in "$@"; do
    if [ "$arg" = "-x509" ]; then
      is_x509=1
    fi
  done
  if [ "$is_x509" = "1" ]; then
    args=()
    skipping=0
    out=""
    prev=""
    for arg in "$@"; do
      if [ "$skipping" = "1" ]; then
        skipping=0
        continue
      fi
      case "$arg" in
        -config) skipping=1 ;;
        *) args+=("$arg") ;;
      esac
      if [ "$prev" = "-out" ]; then
        out=$arg
      fi
      prev=$arg
    done
    env OPENSSL_CONF=%s %s "${args[@]}" || exit $?
    if [ %s = "yes" ]; then
      printf 'not a certificate\n' >"${out}"
    fi
    exit 0
  fi
fi
exec %s "$@"
`, fmt.Sprintf("%q", configPath), fmt.Sprintf("%q", realOpenSSL),
		fmt.Sprintf("%q", corruptFlag), fmt.Sprintf("%q", realOpenSSL))
	writeExecutable(t, f.localBin, "openssl", script)
}

func writeRemoteAlphaESRenewOpenSSLEnvironmentGuard(t *testing.T, binDir, leakLog string) {
	t.Helper()
	realOpenSSL, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("look up openssl: %v", err)
	}
	script := fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
  "req "*|"x509 "*)
    leak=""
    [ -z "${OPENSSL_CONF+x}" ] || leak="${leak}OPENSSL_CONF "
    [ -z "${OPENSSL_CONF_INCLUDE+x}" ] || leak="${leak}OPENSSL_CONF_INCLUDE "
    [ -z "${OPENSSL_MODULES+x}" ] || leak="${leak}OPENSSL_MODULES "
    [ -z "${OPENSSL_ENGINES+x}" ] || leak="${leak}OPENSSL_ENGINES "
    [ -z "${RANDFILE+x}" ] || leak="${leak}RANDFILE "
    [ -z "${HOME+x}" ] || leak="${leak}HOME "
    if [ -n "${leak}" ]; then
      echo "${leak}" >>%s
      exit 97
    fi
    ;;
esac
exec %s "$@"
`, fmt.Sprintf("%q", leakLog), fmt.Sprintf("%q", realOpenSSL))
	writeExecutable(t, binDir, "openssl", script)
}

func runRemoteAlphaESRenewGenerateMaterial(t *testing.T, env []string, scope string) (string, string, int) {
	t.Helper()
	script := filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_es_service_tls_renew.sh")
	function := "remote_alpha_es_service_tls_renew_generate_material"
	if scope == "execution-governance" {
		function = "remote_alpha_es_governance_tls_renew_generate_material"
	}
	workDir := t.TempDir()
	cmd := exec.Command("/bin/bash", "-c", `source "$1"; shift
remote_alpha_es_service_tls_renew_defaults
if "$@"; then status=0; else status=$?; fi
if [ "$status" -ne 0 ] && [ -n "${remote_alpha_es_service_tls_renew_generation_error:-}" ]; then
  echo "${remote_alpha_es_service_tls_renew_generation_error}; no TLS file was changed" >&2
fi
exit "$status"`,
		"es-tls-renew-test", script, function, workDir)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	if err == nil {
		return workDir, string(output), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("generate ES renew material: %v\n%s", err, output)
	}
	return workDir, string(output), exitErr.ExitCode()
}

func remoteAlphaESArtifactInstallSpecs(f *remoteAlphaESServiceTLSFixture) []remoteAlphaESInstallSpec {
	keyUsage := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	ca := &remoteAlphaESCertSpec{
		commonName: "Remote Alpha Internal Runtime Root CA",
		keyUsage:   x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		isCA:       true,
	}
	server := &remoteAlphaESCertSpec{
		commonName: "server.artifact-registry.internal",
		dns:        []string{"server.artifact-registry.internal"},
		ips:        []string{"127.0.0.1"},
		eku:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		keyUsage:   keyUsage,
	}
	agsClient := &remoteAlphaESCertSpec{
		commonName: "client.service.artifact-governance",
		dns:        []string{"client.artifact-governance"},
		uris:       []string{"spiffe://execution.internal/service/artifact-governance"},
		eku:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		keyUsage:   keyUsage,
	}
	esClient := &remoteAlphaESCertSpec{
		commonName: "client.service.execution",
		dns:        []string{"client.execution"},
		uris:       []string{"spiffe://execution.internal/service/execution"},
		eku:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		keyUsage:   keyUsage,
	}
	return []remoteAlphaESInstallSpec{
		{kind: "dir", path: f.arsTLSDir, owner: "root", group: "ars", mode: "0710"},
		{kind: "dir", path: f.agsTLSDir, owner: "root", group: "ags", mode: "0710"},
		{kind: "dir", path: f.esTLSDir, owner: "root", group: "es", mode: "0710"},
		{kind: "file", path: filepath.Join(f.arsTLSDir, "runtime-ca.pem"), owner: "root", group: "ars", mode: "0640", cert: ca},
		{kind: "file", path: filepath.Join(f.arsTLSDir, "ars-server-cert.pem"), owner: "root", group: "ars", mode: "0640", cert: server},
		{kind: "file", path: filepath.Join(f.arsTLSDir, "ars-server-key.pem"), owner: "root", group: "ars", mode: "0640"},
		{kind: "file", path: filepath.Join(f.agsTLSDir, "ags-client-cert.pem"), owner: "root", group: "ags", mode: "0640", cert: agsClient},
		{kind: "file", path: filepath.Join(f.agsTLSDir, "ags-client-key.pem"), owner: "root", group: "ags", mode: "0640"},
		{kind: "file", path: filepath.Join(f.agsTLSDir, "runtime-ca.pem"), owner: "root", group: "ags", mode: "0640", cert: ca},
		{kind: "file", path: filepath.Join(f.esTLSDir, "artifact-registry-client-cert.pem"), owner: "root", group: "es", mode: "0640", cert: esClient},
		{kind: "file", path: filepath.Join(f.esTLSDir, "artifact-registry-client-key.pem"), owner: "root", group: "es", mode: "0640"},
		{kind: "file", path: filepath.Join(f.esTLSDir, "artifact-registry-root-ca.pem"), owner: "root", group: "es", mode: "0640", cert: ca},
	}
}

func remoteAlphaESGovernanceInstallSpecs(f *remoteAlphaESServiceTLSFixture) []remoteAlphaESInstallSpec {
	keyUsage := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	ca := &remoteAlphaESCertSpec{
		commonName: "Remote Alpha Internal EGS Runtime Root CA",
		keyUsage:   x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		isCA:       true,
	}
	server := &remoteAlphaESCertSpec{
		commonName: "server.execution-governance.internal",
		dns:        []string{"server.execution-governance.internal"},
		ips:        []string{"127.0.0.1"},
		eku:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		keyUsage:   keyUsage,
	}
	client := &remoteAlphaESCertSpec{
		commonName: "client.service.execution",
		dns:        []string{"client.execution"},
		uris:       []string{"spiffe://execution.internal/service/execution"},
		eku:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		keyUsage:   keyUsage,
	}
	return []remoteAlphaESInstallSpec{
		{kind: "dir", path: f.egsTLSDir, owner: "root", group: "egs", mode: "0710"},
		{kind: "dir", path: f.esTLSDir, owner: "root", group: "es", mode: "0710"},
		{kind: "file", path: filepath.Join(f.egsTLSDir, "runtime-ca.pem"), owner: "root", group: "egs", mode: "0640", cert: ca},
		{kind: "file", path: filepath.Join(f.egsTLSDir, "egs-server-cert.pem"), owner: "root", group: "egs", mode: "0640", cert: server},
		{kind: "file", path: filepath.Join(f.egsTLSDir, "egs-server-key.pem"), owner: "root", group: "egs", mode: "0640"},
		{kind: "file", path: filepath.Join(f.esTLSDir, "execution-governance-client-cert.pem"), owner: "root", group: "es", mode: "0640", cert: client},
		{kind: "file", path: filepath.Join(f.esTLSDir, "execution-governance-client-key.pem"), owner: "root", group: "es", mode: "0640"},
		{kind: "file", path: filepath.Join(f.esTLSDir, "execution-governance-root-ca.pem"), owner: "root", group: "es", mode: "0640", cert: ca},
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
	if err := os.Chmod(tmpRoot, 0o755); err != nil {
		t.Fatalf("chmod tmpRoot: %v", err)
	}
	specs := remoteAlphaESArtifactInstallSpecs(f)
	oldFiles := remoteAlphaESReadOldFiles(t, specs)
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
	assertRemoteAlphaESInstalled(t, specs, oldFiles, f.installLog, backupDir)
	assertRemoteAlphaLinesExactly(t, "artifact systemctl calls", f.systemLog, remoteAlphaESArtifactSystemctlCalls())
	assertRemoteAlphaLinesExactly(t, "artifact curl calls", f.curlLog, remoteAlphaESArtifactCurlCalls(f))
	assertRemoteAlphaNoPrivateKeyBelow(t, tmpRoot)
}

func TestRemoteAlphaESServiceTLSRenewInternalGovernanceRenewal(t *testing.T) {
	t.Parallel()
	gov := setupRemoteAlphaESGovernanceTLSFixture(t, true)
	writeRemoteAlphaESRenewStandin(t, gov)
	tmpRoot := filepath.Join(gov.root, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o755); err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	if err := os.Chmod(tmpRoot, 0o755); err != nil {
		t.Fatalf("chmod tmpRoot: %v", err)
	}
	specs := remoteAlphaESGovernanceInstallSpecs(gov)
	oldFiles := remoteAlphaESReadOldFiles(t, specs)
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
	backupDir := strings.TrimSpace(mustRead(t, gov.sentinel))
	assertRemoteAlphaESInstalled(t, specs, oldFiles, gov.installLog, backupDir)
	assertRemoteAlphaLinesExactly(t, "governance systemctl calls", gov.systemLog, remoteAlphaESGovernanceSystemctlCalls())
	assertRemoteAlphaLinesExactly(t, "governance curl calls", gov.curlLog, remoteAlphaESGovernanceCurlCalls(gov))
	assertRemoteAlphaNoPrivateKeyBelow(t, tmpRoot)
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
}

func TestRemoteAlphaESServiceTLSRenewInternalReportsOneFailedStep(t *testing.T) {
	t.Parallel()
	type stepCase struct {
		name           string
		scope          string
		env            []string
		restartOverall string
		restarts       map[string]string
		active         string
		probeOverall   string
		probes         map[string]string
		blocker        string
	}
	artifactRestartsPass := map[string]string{"ars.service": "pass", "ags.service": "pass", "es.service": "pass"}
	artifactProbesPass := map[string]string{"ags_client_to_ars_health": "pass", "es_client_to_ars_health": "pass"}
	govRestartsPass := map[string]string{"egs.service": "pass", "es.service": "pass"}
	govProbesPass := map[string]string{"es_client_to_egs_trust_model": "pass"}
	rows := []stepCase{
		{
			name:           "artifact restart ags fails",
			scope:          "artifact-registry",
			env:            []string{"FAKE_SYSTEMCTL_FAIL_SERVICE=ags.service"},
			restartOverall: "fail",
			restarts:       map[string]string{"ars.service": "pass", "ags.service": "fail", "es.service": "pass"},
			active:         "",
			probeOverall:   "pass",
			probes:         artifactProbesPass,
			blocker:        "service restart set did not pass",
		},
		{
			name:           "artifact ags probe fails",
			scope:          "artifact-registry",
			env:            []string{"FAKE_CURL_FAIL_MATCH=ags-client-cert.pem"},
			restartOverall: "pass",
			restarts:       artifactRestartsPass,
			active:         "",
			probeOverall:   "fail",
			probes:         map[string]string{"ags_client_to_ars_health": "fail", "es_client_to_ars_health": "pass"},
			blocker:        "post-renew mTLS probes did not pass",
		},
		{
			name:           "artifact es probe fails",
			scope:          "artifact-registry",
			env:            []string{"FAKE_CURL_FAIL_MATCH=artifact-registry-client-cert.pem"},
			restartOverall: "pass",
			restarts:       artifactRestartsPass,
			active:         "",
			probeOverall:   "fail",
			probes:         map[string]string{"ags_client_to_ars_health": "pass", "es_client_to_ars_health": "fail"},
			blocker:        "post-renew mTLS probes did not pass",
		},
		{
			name:           "governance restart egs fails",
			scope:          "execution-governance",
			env:            []string{"FAKE_SYSTEMCTL_FAIL_SERVICE=egs.service"},
			restartOverall: "fail",
			restarts:       map[string]string{"egs.service": "fail", "es.service": "pass"},
			active:         "pass",
			probeOverall:   "pass",
			probes:         govProbesPass,
			blocker:        "service restart set did not pass",
		},
		{
			name:           "governance is-active fails",
			scope:          "execution-governance",
			env:            []string{"FAKE_SYSTEMCTL_ES_INACTIVE=1"},
			restartOverall: "fail",
			restarts:       govRestartsPass,
			active:         "fail",
			probeOverall:   "pass",
			probes:         govProbesPass,
			blocker:        "service restart set did not pass",
		},
		{
			name:           "governance probe fails",
			scope:          "execution-governance",
			env:            []string{"FAKE_CURL_FAIL_MATCH=execution-governance-client-cert.pem"},
			restartOverall: "pass",
			restarts:       govRestartsPass,
			active:         "pass",
			probeOverall:   "fail",
			probes:         map[string]string{"es_client_to_egs_trust_model": "fail"},
			blocker:        "post-renew mTLS probes did not pass",
		},
	}
	for _, row := range rows {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			var f *remoteAlphaESServiceTLSFixture
			if row.scope == "artifact-registry" {
				f = setupRemoteAlphaESServiceTLSFixture(t, true)
			} else {
				f = setupRemoteAlphaESGovernanceTLSFixture(t, true)
			}
			writeRemoteAlphaESRenewStandin(t, f)
			tmpRoot := filepath.Join(f.root, "tmp")
			if err := os.MkdirAll(tmpRoot, 0o755); err != nil {
				t.Fatalf("mkdir tmpRoot: %v", err)
			}
			if err := os.Chmod(tmpRoot, 0o755); err != nil {
				t.Fatalf("chmod tmpRoot: %v", err)
			}
			var specs []remoteAlphaESInstallSpec
			if row.scope == "artifact-registry" {
				specs = remoteAlphaESArtifactInstallSpecs(f)
			} else {
				specs = remoteAlphaESGovernanceInstallSpecs(f)
			}
			old := remoteAlphaESReadOldFiles(t, specs)
			env := remoteAlphaEnvWithout(f.helperEnv("REMOTE_ALPHA_TEST_TMP_ROOT="+tmpRoot), "PATH")
			env = append(env, "PATH="+f.localBin+string(os.PathListSeparator)+os.Getenv("PATH"))
			env = append(env, row.env...)
			output, code := runRemoteAlphaESServiceTLSRenewInternal(t, env,
				"--scope", row.scope, "--execute-renew", "--summary-path", f.summary)
			if code != 1 {
				t.Fatalf("%s: exit %d\n%s", row.name, code, output)
			}
			summary := readJSONMap(t, f.summary)
			assertJSONPathEquals(t, summary, "result.status", "fail")
			assertJSONPathEquals(t, summary, "result.ok", false)
			assertContainsAll(t, row.name, mustRead(t, f.summary), row.blocker)
			assertRemoteAlphaESRestarts(t, summary, row.restartOverall, row.restarts, row.active)
			assertRemoteAlphaESProbes(t, summary, row.probeOverall, row.probes)
			if row.scope == "artifact-registry" {
				assertRemoteAlphaLinesExactly(t, row.name+" systemctl",
					f.systemLog, remoteAlphaESArtifactSystemctlCalls())
				assertRemoteAlphaLinesExactly(t, row.name+" curl",
					f.curlLog, remoteAlphaESArtifactCurlCalls(f))
			} else {
				assertRemoteAlphaLinesExactly(t, row.name+" systemctl",
					f.systemLog, remoteAlphaESGovernanceSystemctlCalls())
				assertRemoteAlphaLinesExactly(t, row.name+" curl",
					f.curlLog, remoteAlphaESGovernanceCurlCalls(f))
			}
			backupDir := strings.TrimSpace(mustRead(t, f.sentinel))
			assertRemoteAlphaESInstalled(t, specs, old, f.installLog, backupDir)
			assertRemoteAlphaNoPrivateKeyBelow(t, tmpRoot)
		})
	}
}

type remoteAlphaESRenewScopeSpec struct {
	name         string
	commonName   string
	setup        func(t *testing.T, expired bool) *remoteAlphaESServiceTLSFixture
	installSpecs func(*remoteAlphaESServiceTLSFixture) []remoteAlphaESInstallSpec
}

func remoteAlphaESRenewScopeSpecs() []remoteAlphaESRenewScopeSpec {
	return []remoteAlphaESRenewScopeSpec{
		{
			name:         "artifact-registry",
			commonName:   "Remote Alpha Internal Runtime Root CA",
			setup:        setupRemoteAlphaESServiceTLSFixture,
			installSpecs: remoteAlphaESArtifactInstallSpecs,
		},
		{
			name:         "execution-governance",
			commonName:   "Remote Alpha Internal EGS Runtime Root CA",
			setup:        setupRemoteAlphaESGovernanceTLSFixture,
			installSpecs: remoteAlphaESGovernanceInstallSpecs,
		},
	}
}

func TestRemoteAlphaESServiceTLSRenewCAExtensionsIgnoreOpenSSLConf(t *testing.T) {
	t.Parallel()
	configs := []struct {
		name    string
		content string
		missing bool
	}{
		{
			name:    "without v3_ca",
			content: "[req]\ndistinguished_name = dn\nprompt = yes\n[dn]\nCN = placeholder\n",
		},
		{
			name: "v3_ca CA FALSE",
			content: "[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\nprompt = yes\n[dn]\nCN = placeholder\n" +
				"[v3_ca]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature\n",
		},
		{
			name:    "missing path",
			missing: true,
		},
	}
	for _, scope := range remoteAlphaESRenewScopeSpecs() {
		scope := scope
		for _, config := range configs {
			config := config
			t.Run(scope.name+"/"+config.name, func(t *testing.T) {
				t.Parallel()
				configPath := filepath.Join(t.TempDir(), "openssl.cnf")
				if !config.missing {
					if err := os.WriteFile(configPath, []byte(config.content), 0o600); err != nil {
						t.Fatalf("write config %s: %v", configPath, err)
					}
				}
				env := remoteAlphaEnvWithout(os.Environ(), "OPENSSL_CONF")
				env = append(env, "OPENSSL_CONF="+configPath)
				workDir, output, code := runRemoteAlphaESRenewGenerateMaterial(t, env, scope.name)
				if code != 0 {
					t.Fatalf("%s/%s: generate material exit %d\n%s", scope.name, config.name, code, output)
				}
				assertRemoteAlphaESCaExtensions(t, scope.name+"/"+config.name,
					[]byte(mustRead(t, filepath.Join(workDir, "runtime-ca.pem"))), scope.commonName)
			})
		}
	}
}

func TestRemoteAlphaESServiceTLSRenewGenerationDropsCallerOpenSSLEnvironment(t *testing.T) {
	t.Parallel()
	for _, scope := range remoteAlphaESRenewScopeSpecs() {
		scope := scope
		t.Run(scope.name, func(t *testing.T) {
			t.Parallel()
			bin := t.TempDir()
			leakLog := filepath.Join(t.TempDir(), "openssl-env-leak.log")
			writeRemoteAlphaESRenewOpenSSLEnvironmentGuard(t, bin, leakLog)
			env := remoteAlphaEnvWithout(os.Environ(), "PATH")
			env = append(env, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			for _, key := range []string{"OPENSSL_CONF", "OPENSSL_CONF_INCLUDE", "OPENSSL_MODULES", "OPENSSL_ENGINES", "RANDFILE", "HOME"} {
				env = remoteAlphaEnvWithout(env, key)
			}
			hostile := filepath.Join(t.TempDir(), "caller-openssl")
			env = append(env,
				"OPENSSL_CONF="+filepath.Join(hostile, "openssl.cnf"),
				"OPENSSL_CONF_INCLUDE="+filepath.Join(hostile, "include"),
				"OPENSSL_MODULES="+filepath.Join(hostile, "modules"),
				"OPENSSL_ENGINES="+filepath.Join(hostile, "engines"),
				"RANDFILE="+filepath.Join(hostile, "rand"),
				"HOME="+filepath.Join(hostile, "home"),
			)
			workDir, output, code := runRemoteAlphaESRenewGenerateMaterial(t, env, scope.name)
			if leak := readIfExists(leakLog); leak != "<missing>" {
				t.Fatalf("%s: generation openssl inherited caller environment: %s\n%s", scope.name, leak, output)
			}
			if code != 0 {
				t.Fatalf("%s: generate material exit %d\n%s", scope.name, code, output)
			}
			assertRemoteAlphaESCaExtensions(t, scope.name,
				[]byte(mustRead(t, filepath.Join(workDir, "runtime-ca.pem"))), scope.commonName)
		})
	}
}

func TestRemoteAlphaESServiceTLSRenewRefusesNewCACertificateWithWrongExtensions(t *testing.T) {
	t.Parallel()
	const head = "[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\nprompt = yes\n[dn]\nCN = placeholder\n[v3_ca]\n"
	rows := []struct {
		name    string
		config  string
		corrupt bool
		want    string
	}{
		{
			name:   "no extensions",
			config: "[req]\ndistinguished_name = dn\nprompt = yes\n[dn]\nCN = placeholder\n",
			want:   "basic constraints are missing; key usage is missing",
		},
		{
			name:   "basic constraints missing",
			config: head + "keyUsage = critical,keyCertSign,cRLSign\n",
			want:   "basic constraints are missing",
		},
		{
			name:   "basic constraints not critical",
			config: head + "basicConstraints = CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n",
			want:   "basic constraints are not marked critical",
		},
		{
			name:   "basic constraints not CA TRUE",
			config: head + "basicConstraints = critical,CA:FALSE\nkeyUsage = critical,keyCertSign,cRLSign\n",
			want:   "basic constraints are not CA:TRUE",
		},
		{
			name:   "key usage missing",
			config: head + "basicConstraints = critical,CA:TRUE\n",
			want:   "key usage is missing",
		},
		{
			name:   "key usage not critical",
			config: head + "basicConstraints = critical,CA:TRUE\nkeyUsage = keyCertSign,cRLSign\n",
			want:   "key usage is not marked critical",
		},
		{
			name:   "key usage missing cRLSign",
			config: head + "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\n",
			want:   "key usage is not exactly keyCertSign, cRLSign",
		},
		{
			name:   "key usage missing keyCertSign",
			config: head + "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,cRLSign\n",
			want:   "key usage is not exactly keyCertSign, cRLSign",
		},
		{
			name:   "key usage extra",
			config: head + "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign,digitalSignature\n",
			want:   "key usage is not exactly keyCertSign, cRLSign",
		},
		{
			name:    "unreadable certificate",
			config:  head + "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n",
			corrupt: true,
			want:    "cannot read the certificate",
		},
	}
	for _, scope := range remoteAlphaESRenewScopeSpecs() {
		scope := scope
		for _, row := range rows {
			row := row
			t.Run(scope.name+"/"+row.name, func(t *testing.T) {
				t.Parallel()
				f := scope.setup(t, true)
				writeRemoteAlphaESRenewStandin(t, f)
				configPath := filepath.Join(t.TempDir(), "tampered-ca.cnf")
				if err := os.WriteFile(configPath, []byte(row.config), 0o600); err != nil {
					t.Fatalf("write tampered config: %v", err)
				}
				writeRemoteAlphaESRenewTamperedCAOpenSSL(t, f, configPath, row.corrupt)
				tmpRoot := remoteAlphaESRenewTmpRoot(t, f)
				specs := scope.installSpecs(f)
				old := remoteAlphaESReadOldFiles(t, specs)
				env := f.helperEnv(
					"PATH="+f.localBin+string(os.PathListSeparator)+os.Getenv("PATH"),
					"REMOTE_ALPHA_TEST_TMP_ROOT="+tmpRoot,
				)
				output, code := runRemoteAlphaESServiceTLSRenewInternal(t, env,
					"--scope", scope.name, "--execute-renew", "--summary-path", f.summary)
				assertRemoteAlphaRefusalOnce(t, scope.name+"/"+row.name, output, code, 1, row.want)
				if lines := strings.Split(strings.TrimSpace(output), "\n"); len(lines) != 1 {
					t.Fatalf("%s/%s: output = %q, want one line", scope.name, row.name, output)
				}
				assertContainsAll(t, scope.name+"/"+row.name+" identifies certificate", output,
					"new CA certificate "+scope.commonName, "; no TLS file was changed")
				assertContainsNone(t, scope.name+"/"+row.name+" is not an earlier refusal", output,
					"cannot make the new keys and certificates")
				assertPathAbsent(t, f.installLog)
				assertPathAbsent(t, f.systemLog)
				assertPathAbsent(t, f.curlLog)
				assertRemoteAlphaESFilesUnchanged(t, specs, old)
			})
		}
	}
}
