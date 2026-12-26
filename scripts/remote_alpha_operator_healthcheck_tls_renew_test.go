package scripts_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type remoteAlphaOperatorHealthcheckTLSFixture struct {
	root       string
	localBin   string
	summary    string
	backupRoot string
	sentinel   string
	installLog string
	curlLog    string
	tlsDir     string
	esConfig   string
	healthEnv  string
}

func remoteAlphaOperatorHealthcheckTLSScriptPath() string {
	return filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_operator_healthcheck_tls_renew.sh")
}

func setupRemoteAlphaOperatorHealthcheckTLSFixture(t *testing.T, expired bool, spiffeURIs ...string) *remoteAlphaOperatorHealthcheckTLSFixture {
	t.Helper()
	return setupRemoteAlphaOperatorHealthcheckTLSFixtureWithLeaf(t, expired, func(caPEM []byte, caKey *rsa.PrivateKey, notBefore, notAfter time.Time) ([]byte, []byte) {
		return remoteAlphaGenerateOperatorClientLeaf(t, caPEM, caKey, spiffeURIs, notBefore, notAfter)
	})
}

// setupRemoteAlphaOperatorHealthcheckTLSFixtureWithLeaf is the fixture with
// an operator client leaf made by leaf, signed by the fixture CA.
func setupRemoteAlphaOperatorHealthcheckTLSFixtureWithLeaf(t *testing.T, expired bool, leaf func(caPEM []byte, caKey *rsa.PrivateKey, notBefore, notAfter time.Time) ([]byte, []byte)) *remoteAlphaOperatorHealthcheckTLSFixture {
	t.Helper()
	now := time.Now().UTC()
	notBefore := now.Add(-48 * time.Hour)
	notAfter := now.Add(30 * 24 * time.Hour)
	if expired {
		notBefore = now.Add(-96 * time.Hour)
		notAfter = now.Add(-24 * time.Hour)
	}

	root := t.TempDir()
	fixture := &remoteAlphaOperatorHealthcheckTLSFixture{
		root:       root,
		localBin:   filepath.Join(root, "bin"),
		summary:    filepath.Join(root, "summary", "operator-healthcheck-tls-renew-summary.json"),
		backupRoot: filepath.Join(root, "backup"),
		sentinel:   filepath.Join(root, "backup-sentinel.txt"),
		installLog: filepath.Join(root, "install.log"),
		curlLog:    filepath.Join(root, "curl.log"),
		tlsDir:     filepath.Join(root, "etc", "execution-substrate", "tls"),
		esConfig:   filepath.Join(root, "etc", "execution-substrate", "es.json"),
		healthEnv:  filepath.Join(root, "etc", "execution-substrate", "healthcheck.env"),
	}
	for _, dir := range []string{fixture.localBin, fixture.tlsDir, filepath.Dir(fixture.summary), fixture.backupRoot, filepath.Dir(fixture.esConfig)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	caCertPEM, caKey, _ := remoteAlphaGenerateCA(t, now.Add(-48*time.Hour), now.Add(365*24*time.Hour))
	writeFile(t, filepath.Join(fixture.tlsDir, "runtime-ca.pem"), caCertPEM, 0o640)
	writeFile(t, filepath.Join(fixture.tlsDir, "server-client-ca.pem"), caCertPEM, 0o640)
	writeFile(t, filepath.Join(fixture.tlsDir, "combined-service-ca-bundle.pem"), caCertPEM, 0o640)

	cert, key := leaf(caCertPEM, caKey, notBefore, notAfter)
	writeFile(t, filepath.Join(fixture.tlsDir, "operator-client-cert.pem"), cert, 0o644)
	writeFile(t, filepath.Join(fixture.tlsDir, "operator-client-key.pem"), key, 0o600)

	writeFile(t, fixture.esConfig, []byte(fmt.Sprintf(`{"tls":{"client_ca_file":%q}}`,
		filepath.Join(fixture.tlsDir, "server-client-ca.pem"),
	)), 0o600)
	writeFile(t, fixture.healthEnv, []byte(fmt.Sprintf("OPERATOR_CERT=%s\nOPERATOR_KEY=%s\nCA_CERT=%s\nES_BASE_URL=https://127.0.0.1:9443\n",
		filepath.Join(fixture.tlsDir, "operator-client-cert.pem"),
		filepath.Join(fixture.tlsDir, "operator-client-key.pem"),
		filepath.Join(fixture.tlsDir, "combined-service-ca-bundle.pem"),
	)), 0o600)

	return fixture
}

func (f *remoteAlphaOperatorHealthcheckTLSFixture) helperEnv(extra ...string) []string {
	env := append(os.Environ(),
		"REMOTE_ALPHA_TEST_ALLOW_NON_ROOT=1",
		"REMOTE_ALPHA_TEST_BACKUP_ROOT="+f.backupRoot,
		"REMOTE_ALPHA_TEST_BACKUP_SENTINEL_PATH="+f.sentinel,
		"REMOTE_ALPHA_TEST_TIMESTAMP=20260525T040000Z",
		"remote_alpha_operator_healthcheck_tls_expected_es_config_path="+f.esConfig,
		"remote_alpha_operator_healthcheck_tls_expected_healthcheck_env_path="+f.healthEnv,
		"remote_alpha_operator_healthcheck_tls_expected_operator_cert_path="+filepath.Join(f.tlsDir, "operator-client-cert.pem"),
		"remote_alpha_operator_healthcheck_tls_expected_operator_key_path="+filepath.Join(f.tlsDir, "operator-client-key.pem"),
		"remote_alpha_operator_healthcheck_tls_expected_healthcheck_server_ca_path="+filepath.Join(f.tlsDir, "combined-service-ca-bundle.pem"),
	)
	env = append(env, extra...)
	return env
}

func runRemoteAlphaOperatorHealthcheckTLSRenew(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("/bin/bash", append([]string{remoteAlphaOperatorHealthcheckTLSScriptPath()}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	return string(output), err
}

// runStagedRemoteAlphaOperatorHealthcheckTLSRenew runs the helper the way
// the Mac-side operator-healthcheck-tls routes run it on the remote host: from
// a directory that holds only the two staged shell scripts, in their
// scripts/ and scripts/internal/ layout, and nothing else from the repository.
func runStagedRemoteAlphaOperatorHealthcheckTLSRenew(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	stage := t.TempDir()
	for _, rel := range []string{
		filepath.Join("scripts", "remote_alpha_operator_healthcheck_tls_renew.sh"),
		filepath.Join("scripts", "internal", "remote_alpha_operator_healthcheck_tls_renew.sh"),
	} {
		content, err := os.ReadFile(filepath.Join(executionSubstrateRepoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(stage, rel)), 0o755); err != nil {
			t.Fatalf("mkdir for %s: %v", rel, err)
		}
		writeFile(t, filepath.Join(stage, rel), content, 0o755)
	}
	cmd := exec.Command("/bin/bash", append([]string{filepath.Join(stage, "scripts", "remote_alpha_operator_healthcheck_tls_renew.sh")}, args...)...)
	cmd.Dir = stage
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func TestRemoteAlphaOperatorHealthcheckTLSStatusDetectsExpiredLegacyOperatorCertAndExpectedIdentity(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, true, "spiffe://execution.internal/operator")
	output, err := runRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
	if err == nil {
		t.Fatalf("expected expired operator healthcheck cert status to fail, output=%s", output)
	}
	assertContainsAll(t, "expired operator healthcheck status output", output, fixture.summary)
	assertContainsNone(t, "expired operator healthcheck status output", output, "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN CERTIFICATE")

	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "mode.name", "status")
	assertJSONPathEquals(t, summary, "mode.non_mutating", true)
	assertJSONPathEquals(t, summary, "result.status", "fail")
	assertJSONPathEquals(t, summary, "certificate.expired", true)
	assertJSONPathEquals(t, summary, "identity.expected_uri", "spiffe://execution.internal/operator/local")
	assertJSONPathEquals(t, summary, "identity.legacy_operator_uri_present", true)
	assertJSONPathEquals(t, summary, "identity.matches_current_allowlist", false)
	assertJSONPathEquals(t, summary, "security.private_key_pem_bodies_in_summary", false)
	assertFileContainsNoSecrets(t, fixture.summary)
}

func TestRemoteAlphaOperatorHealthcheckTLSStatusDetectsLegacyOperatorIdentityMismatch(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator")
	output, err := runRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
	if err == nil {
		t.Fatalf("expected legacy operator URI status to fail, output=%s", output)
	}
	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "identity.expected_uri", "spiffe://execution.internal/operator/local")
	assertJSONPathEquals(t, summary, "identity.legacy_operator_uri_present", true)
	assertJSONPathEquals(t, summary, "identity.matches_current_allowlist", false)
	assertJSONPathEquals(t, summary, "identity.classification", "legacy_operator_identity_requires_operator_local_renewal")
	assertFileContainsNoSecrets(t, fixture.summary)
}

func TestRemoteAlphaOperatorHealthcheckTLSStatusDetectsValidOperatorCert(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
	output, err := runRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
	if err != nil {
		t.Fatalf("expected valid operator healthcheck cert status to pass: %v\n%s\nsummary=%s", err, output, readIfExists(fixture.summary))
	}
	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "result.status", "pass")
	assertJSONPathEquals(t, summary, "result.ok", true)
	assertJSONPathEquals(t, summary, "identity.matches_current_allowlist", true)
	assertJSONPathEquals(t, summary, "identity.uri_san_count", float64(1))
	assertJSONPathEquals(t, summary, "identity.legacy_operator_uri_present", false)
	assertJSONPathEquals(t, summary, "identity.classification", "current_operator_local_identity")
	assertJSONPathEquals(t, summary, "key_pair.matches", true)
	assertContainsAll(t, "certificate metadata", mustRead(t, fixture.summary), "client.operator", "Remote Alpha Internal Runtime Root CA")
	assertJSONPathEquals(t, summary, "certificate.sha256",
		fmt.Sprintf("%x", sha256.Sum256([]byte(mustRead(t, filepath.Join(fixture.tlsDir, "operator-client-cert.pem"))))))
	info, err := os.Stat(filepath.Join(fixture.tlsDir, "operator-client-cert.pem"))
	if err != nil {
		t.Fatalf("stat operator cert: %v", err)
	}
	assertJSONPathEquals(t, summary, "file_policy_before_or_current.operator_cert.mode", fmt.Sprintf("%04o", info.Mode().Perm()))
	for _, item := range summary["verification"].([]any) {
		record := item.(map[string]any)
		if record["status"] != "pass" {
			t.Fatalf("expected operator verification pass, got %#v", record)
		}
	}
	assertFileContainsNoSecrets(t, fixture.summary)
}

// ES refuses a certificate with more than one URI SAN (caller authentication
// contract, contracts.md section 3A), so the status fails even when one of
// the URI SANs is the expected identity. URI SANs are compared whole, not as
// substrings of the OpenSSL text.
func TestRemoteAlphaOperatorHealthcheckTLSStatusRequiresExactlyTheExpectedURISAN(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		uris           []string
		count          int
		legacy         bool
		classification string
	}{
		{name: "expected and another identity", uris: []string{"spiffe://execution.internal/operator/local", "spiffe://execution.internal/service/execution"}, count: 2, classification: "operator_identity_mismatch"},
		{name: "legacy and expected", uris: []string{"spiffe://execution.internal/operator", "spiffe://execution.internal/operator/local"}, count: 2, legacy: true, classification: "legacy_operator_identity_requires_operator_local_renewal"},
		{name: "expected twice", uris: []string{"spiffe://execution.internal/operator/local", "spiffe://execution.internal/operator/local"}, count: 2, classification: "operator_identity_mismatch"},
		{name: "expected as a prefix", uris: []string{"spiffe://execution.internal/operator/local-evil"}, count: 1, classification: "operator_identity_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, tc.uris...)
			output, err := runRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
			if err == nil {
				t.Fatalf("expected operator certificate with URI SANs %q to fail status, output=%s", tc.uris, output)
			}
			summary := readJSONMap(t, fixture.summary)
			assertJSONPathEquals(t, summary, "result.status", "fail")
			assertJSONPathEquals(t, summary, "identity.status", "fail")
			assertJSONPathEquals(t, summary, "identity.matches_current_allowlist", false)
			assertJSONPathEquals(t, summary, "identity.uri_san_count", float64(tc.count))
			assertJSONPathEquals(t, summary, "identity.legacy_operator_uri_present", tc.legacy)
			assertJSONPathEquals(t, summary, "identity.classification", tc.classification)
			assertContainsAll(t, "operator certificate URI SAN blocker", readIfExists(fixture.summary), "operator certificate must carry exactly one URI SAN, spiffe://execution.internal/operator/local")
			assertFileContainsNoSecrets(t, fixture.summary)
		})
	}
}

// The status reads the URI SANs from the certificate's DER structure. OpenSSL
// prints the SAN of each of these certificates with the text
// "URI:spiffe://execution.internal/operator/local", as if that were the only
// URI SAN, and ES refuses each of them (red-team N1, re-audit O7-1). The
// helper runs from the staged layout, so the decoding needs nothing beyond the
// two shell scripts the Mac-side route stages.
func TestRemoteAlphaOperatorHealthcheckTLSStatusDecodesURISANsFromTheCertificate(t *testing.T) {
	t.Parallel()
	const expected = "spiffe://execution.internal/operator/local"
	dns := func(name string) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)}
	}
	uri := func(value string) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(value)}
	}
	for _, tc := range []struct {
		name           string
		names          []asn1.RawValue
		count          any
		classification string
	}{
		{name: "comma inside the URI", names: []asn1.RawValue{dns("client.operator"), uri(expected + ",evil")}, count: float64(1), classification: "operator_identity_mismatch"},
		{name: "space inside the URI", names: []asn1.RawValue{dns("client.operator"), uri(expected + " evil")}, count: nil, classification: "operator_identity_malformed"},
		{name: "DNS entry text inside the URI", names: []asn1.RawValue{dns("client.operator"), uri(expected + ", DNS:x")}, count: nil, classification: "operator_identity_malformed"},
		{name: "URI text inside a DNS name", names: []asn1.RawValue{dns("client.operator, URI:" + expected)}, count: float64(0), classification: "operator_identity_mismatch"},
		{name: "URI text inside a DNS name and another URI", names: []asn1.RawValue{dns("x, URI:" + expected), uri(expected + "-evil")}, count: float64(1), classification: "operator_identity_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rawSAN, err := asn1.Marshal(tc.names)
			if err != nil {
				t.Fatalf("encode subjectAltName: %v", err)
			}
			fixture := setupRemoteAlphaOperatorHealthcheckTLSFixtureWithLeaf(t, false, func(caPEM []byte, caKey *rsa.PrivateKey, notBefore, notAfter time.Time) ([]byte, []byte) {
				return remoteAlphaGenerateOperatorClientLeafWithSAN(t, caPEM, caKey, nil, rawSAN, notBefore, notAfter)
			})
			output, err := runStagedRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
			if err == nil {
				t.Fatalf("expected the status to fail, output=%s", output)
			}
			summary := readJSONMap(t, fixture.summary)
			identity, ok := summary["identity"].(map[string]any)
			if !ok {
				t.Fatalf("summary has no identity object: %#v", summary)
			}
			if text, _ := identity["subject_alt_name"].(string); !strings.Contains(text, "URI:"+expected) {
				t.Fatalf("OpenSSL SAN text %q does not show the expected URI; the case does not test what it claims", text)
			}
			if _, ok := identity["uri_san_count"]; !ok {
				t.Fatalf("identity has no uri_san_count: %#v", identity)
			}
			assertJSONPathEquals(t, summary, "result.status", "fail")
			assertJSONPathEquals(t, summary, "identity.status", "fail")
			assertJSONPathEquals(t, summary, "identity.matches_current_allowlist", false)
			assertJSONPathEquals(t, summary, "identity.uri_san_count", tc.count)
			assertJSONPathEquals(t, summary, "identity.legacy_operator_uri_present", false)
			assertJSONPathEquals(t, summary, "identity.classification", tc.classification)
			assertContainsAll(t, "operator certificate URI SAN blocker", readIfExists(fixture.summary), "operator certificate must carry exactly one URI SAN, spiffe://execution.internal/operator/local")
			assertFileContainsNoSecrets(t, fixture.summary)
		})
	}
}

// The staged helper alone passes a certificate whose only URI SAN is the
// expected identity, beside a DNS name, as every operator certificate the repo
// issues carries.
func TestRemoteAlphaOperatorHealthcheckTLSStagedStatusPassesTheExpectedIdentity(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
	output, err := runStagedRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
	if err != nil {
		t.Fatalf("expected the staged status to pass: %v\n%s\nsummary=%s", err, output, readIfExists(fixture.summary))
	}
	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "result.status", "pass")
	assertJSONPathEquals(t, summary, "identity.status", "pass")
	assertJSONPathEquals(t, summary, "identity.uri_san_count", float64(1))
	assertJSONPathEquals(t, summary, "identity.end_entity", true)
	assertJSONPathEquals(t, summary, "identity.client_auth_usage", true)
	assertJSONPathEquals(t, summary, "identity.classification", "current_operator_local_identity")
	assertFileContainsNoSecrets(t, fixture.summary)
}

// A certificate file that OpenSSL cannot read has no known URI SANs. The
// status counts none and calls the identity malformed, not a plain mismatch.
func TestRemoteAlphaOperatorHealthcheckTLSStatusCallsAnUnreadableCertificateMalformed(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixtureWithLeaf(t, false, func(caPEM []byte, caKey *rsa.PrivateKey, notBefore, notAfter time.Time) ([]byte, []byte) {
		_, key := remoteAlphaGenerateOperatorClientLeaf(t, caPEM, caKey, []string{"spiffe://execution.internal/operator/local"}, notBefore, notAfter)
		return []byte("not a certificate\n"), key
	})
	output, err := runStagedRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
	if err == nil {
		t.Fatalf("expected the status to fail, output=%s", output)
	}
	summary := readJSONMap(t, fixture.summary)
	identity, ok := summary["identity"].(map[string]any)
	if !ok {
		t.Fatalf("summary has no identity object: %#v", summary)
	}
	if count, ok := identity["uri_san_count"]; !ok || count != nil {
		t.Fatalf("identity.uri_san_count = %#v (present %v), want null", count, ok)
	}
	assertJSONPathEquals(t, summary, "result.status", "fail")
	assertJSONPathEquals(t, summary, "identity.status", "fail")
	assertJSONPathEquals(t, summary, "identity.matches_current_allowlist", false)
	assertJSONPathEquals(t, summary, "identity.classification", "operator_identity_malformed")
	for _, key := range []string{"end_entity", "client_auth_usage"} {
		if value, ok := identity[key]; !ok || value != nil {
			t.Fatalf("identity.%s = %#v (present %v), want null", key, value, ok)
		}
	}
	assertFileContainsNoSecrets(t, fixture.summary)
}

// ES refuses a client certificate that is not an end-entity certificate
// (contracts.md section 3A), and Go's TLS server refuses one whose extended
// key usage does not allow client authentication. The staged status refuses
// them too, although the URI SAN is the expected one (audit 11, A11-4).
func TestRemoteAlphaOperatorHealthcheckTLSStatusRefusesWhatESRefusesAsAClientCertificate(t *testing.T) {
	t.Parallel()
	const expected = "spiffe://execution.internal/operator/local"
	for _, tc := range []struct {
		name           string
		edit           func(*x509.Certificate)
		endEntity      bool
		clientAuth     bool
		classification string
		blocker        string
	}{
		{name: "CA", edit: func(c *x509.Certificate) { c.IsCA = true }, endEntity: false, clientAuth: true, classification: "operator_identity_not_end_entity", blocker: "operator certificate must be an end-entity certificate"},
		{name: "keyCertSign", edit: func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign }, endEntity: false, clientAuth: true, classification: "operator_identity_not_end_entity", blocker: "operator certificate must be an end-entity certificate"},
		{name: "cRLSign", edit: func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCRLSign }, endEntity: false, clientAuth: true, classification: "operator_identity_not_end_entity", blocker: "operator certificate must be an end-entity certificate"},
		{name: "serverAuth only", edit: func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }, endEntity: true, clientAuth: false, classification: "operator_identity_not_for_client_auth", blocker: "operator certificate extended key usage must allow client authentication"},
		{name: "unknown usage only", edit: func(c *x509.Certificate) {
			c.ExtKeyUsage = nil
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 55555, 1}}
		}, endEntity: true, clientAuth: false, classification: "operator_identity_not_for_client_auth", blocker: "operator certificate extended key usage must allow client authentication"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := setupRemoteAlphaOperatorHealthcheckTLSFixtureWithLeaf(t, false, func(caPEM []byte, caKey *rsa.PrivateKey, notBefore, notAfter time.Time) ([]byte, []byte) {
				return remoteAlphaGenerateOperatorClientLeafWithSAN(t, caPEM, caKey, []string{expected}, nil, notBefore, notAfter, tc.edit)
			})
			output, err := runStagedRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
			if err == nil {
				t.Fatalf("expected the status to fail, output=%s", output)
			}
			summary := readJSONMap(t, fixture.summary)
			assertJSONPathEquals(t, summary, "result.status", "fail")
			assertJSONPathEquals(t, summary, "identity.status", "fail")
			assertJSONPathEquals(t, summary, "identity.matches_current_allowlist", true)
			assertJSONPathEquals(t, summary, "identity.uri_san_count", float64(1))
			assertJSONPathEquals(t, summary, "identity.end_entity", tc.endEntity)
			assertJSONPathEquals(t, summary, "identity.client_auth_usage", tc.clientAuth)
			assertJSONPathEquals(t, summary, "identity.classification", tc.classification)
			text := readIfExists(fixture.summary)
			assertContainsAll(t, "operator certificate client-certificate blocker", text, tc.blocker)
			assertContainsNone(t, "operator certificate client-certificate blocker", text, "operator certificate must carry exactly one URI SAN")
			assertFileContainsNoSecrets(t, fixture.summary)
		})
	}
	// A client certificate without key usages, or with anyExtendedKeyUsage,
	// is one that ES accepts, so its identity check passes. The helper's
	// openssl verify -purpose sslclient check is stricter than Go and
	// refuses anyExtendedKeyUsage without clientAuth, so that status fails
	// on the verification alone.
	for _, tc := range []struct {
		name         string
		edit         func(*x509.Certificate)
		verification string
	}{
		{name: "no key usages", edit: func(c *x509.Certificate) { c.KeyUsage = 0; c.ExtKeyUsage = nil }, verification: "pass"},
		{name: "clientAuth among others", edit: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		}, verification: "pass"},
		{name: "anyExtendedKeyUsage", edit: func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }, verification: "fail"},
	} {
		t.Run("identity passes: "+tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := setupRemoteAlphaOperatorHealthcheckTLSFixtureWithLeaf(t, false, func(caPEM []byte, caKey *rsa.PrivateKey, notBefore, notAfter time.Time) ([]byte, []byte) {
				return remoteAlphaGenerateOperatorClientLeafWithSAN(t, caPEM, caKey, []string{expected}, nil, notBefore, notAfter, tc.edit)
			})
			output, err := runStagedRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1"), "--status", "--summary-path", fixture.summary)
			if (err == nil) != (tc.verification == "pass") {
				t.Fatalf("status error = %v, want the status to %s with the verification\n%s\nsummary=%s", err, tc.verification, output, readIfExists(fixture.summary))
			}
			summary := readJSONMap(t, fixture.summary)
			assertJSONPathEquals(t, summary, "identity.status", "pass")
			assertJSONPathEquals(t, summary, "identity.end_entity", true)
			assertJSONPathEquals(t, summary, "identity.client_auth_usage", true)
			assertJSONPathEquals(t, summary, "identity.classification", "current_operator_local_identity")
			verifications, _ := summary["verification"].([]any)
			found := false
			for _, item := range verifications {
				check, _ := item.(map[string]any)
				if check["label"] == "operator_client_cert_against_es_server_client_ca" {
					found = true
					assertJSONPathEquals(t, check, "status", tc.verification)
				}
			}
			if !found {
				t.Fatalf("no operator client certificate verification in the summary: %s", readIfExists(fixture.summary))
			}
		})
	}
}

func TestRemoteAlphaOperatorHealthcheckTLSRenewHelperRejectsSecretLikeArgs(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
	output, err := runRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv(), "--private-key", "dummy")
	if err == nil {
		t.Fatalf("expected secret-like helper args to fail")
	}
	assertContainsAll(t, "operator healthcheck secret arg refusal", output, "does not accept secret-like CLI arguments")
	assertContainsNone(t, "operator healthcheck secret arg refusal", output, "dummy", "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE")
}

func TestRemoteAlphaOperatorHealthcheckTLSRenewFailsBeforeMutationWithoutDocumentedSignerTopology(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, true, "spiffe://execution.internal/operator")

	output, err := runRemoteAlphaOperatorHealthcheckTLSRenew(t, fixture.helperEnv(), "--execute-renew", "--summary-path", fixture.summary)
	if err == nil {
		t.Fatalf("expected unsupported operator healthcheck renew topology to fail\noutput=%s\nsummary=%s",
			output, readIfExists(fixture.summary))
	}
	assertContainsAll(t, "unsupported operator healthcheck renew output",
		output,
		"unsupported_signing_topology",
		"future documented CA custody/signing design",
		fixture.summary,
	)
	assertContainsNone(t, "unsupported operator healthcheck renew output",
		output,
		"runtime-ca-key.pem",
		"BEGIN PRIVATE KEY",
		"BEGIN RSA PRIVATE KEY",
		"BEGIN CERTIFICATE",
	)
	assertFileContainsNoSecrets(t, fixture.summary)

	if _, err := os.Stat(fixture.sentinel); !os.IsNotExist(err) {
		t.Fatalf("backup sentinel should not be written before unsupported renew failure: %v", err)
	}
	if _, err := os.Stat(fixture.installLog); !os.IsNotExist(err) {
		t.Fatalf("install should not run before unsupported renew failure: %v", err)
	}
	if _, err := os.Stat(fixture.curlLog); !os.IsNotExist(err) {
		t.Fatalf("post-renew probes should not run before unsupported renew failure: %v", err)
	}

	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "mode.name", "execute_renew")
	assertJSONPathEquals(t, summary, "result.status", "fail")
	assertJSONPathEquals(t, summary, "result.failure_class", "unsupported_signing_topology")
	assertJSONPathEquals(t, summary, "renewal_topology.status", "unsupported")
	assertJSONPathEquals(t, summary, "renewal_topology.failure_class", "unsupported_signing_topology")
	assertJSONPathEquals(t, summary, "renewal_topology.mutation_started", false)
	assertJSONPathEquals(t, summary, "renewal_topology.retained_remote_ca_key_required", false)
	assertJSONPathEquals(t, summary, "renewal_topology.documented_signing_topology", false)
	assertJSONPathEquals(t, summary, "backup.status", "not_run")
	assertJSONPathEquals(t, summary, "install_policy.status", "not_run")
	assertJSONPathEquals(t, summary, "service_restarts.status", "not_required")
	assertJSONPathEquals(t, summary, "probes.status", "not_run")
	assertJSONPathEquals(t, summary, "identity.expected_uri", "spiffe://execution.internal/operator/local")
	assertJSONPathEquals(t, summary, "identity.legacy_operator_uri_present", true)
	assertJSONPathEquals(t, summary, "identity.matches_current_allowlist", false)
	assertJSONPathEquals(t, summary, "certificate.expired", true)
	assertJSONPathEquals(t, summary, "security.private_key_pem_bodies_printed", false)
	assertContainsNone(t, "unsupported operator healthcheck renew summary", readIfExists(fixture.summary), "runtime-ca-key.pem", "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE")
}

func TestRemoteAlphaOperatorHealthcheckTLSRenewDoesNotUseRetainedRuntimeCAKeyTopology(t *testing.T) {
	t.Parallel()
	source := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "internal", "remote_alpha_operator_healthcheck_tls_renew.sh"))
	assertContainsNone(t, "operator healthcheck renew retained CA-key topology",
		source,
		"runtime-ca-key.pem",
		"REMOTE_ALPHA_SIGNING_CA_KEY_PATH",
		"signing CA private key is missing",
	)
}

func runRemoteAlphaOperatorHealthcheckTLSRenewExit(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	output, err := runRemoteAlphaOperatorHealthcheckTLSRenew(t, env, args...)
	if err == nil {
		return output, 0
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("run operator healthcheck helper: %v\n%s", err, output)
	}
	return output, exitErr.ExitCode()
}

func assertRemoteAlphaRefusalOnce(t *testing.T, label, output string, code, wantCode int, want string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("%s: exit code %d, want %d\n%s", label, code, wantCode, output)
	}
	if got := strings.Count(output, want); got != 1 {
		t.Fatalf("%s: refusal %q printed %d times, want once\n%s", label, want, got, output)
	}
}

func remoteAlphaEnvWithout(env []string, key string) []string {
	var filtered []string
	for _, entry := range env {
		if !strings.HasPrefix(entry, key+"=") {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

func remoteAlphaCommandBin(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		target, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("look up %s: %v", name, err)
		}
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatalf("symlink %s: %v", name, err)
		}
	}
	return dir
}

func assertPathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s exists: %v", path, err)
	}
}

func TestRemoteAlphaOperatorHealthcheckTLSRenewRefusesArgumentsAndNonRootBeforeContact(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
	writeExecutable(t, fixture.localBin, "id", "#!/bin/sh\nprintf '%s\\n' 1000\n")
	baseEnv := fixture.helperEnv(
		"REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1",
		"PATH="+fixture.localBin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)
	rows := []struct {
		name        string
		args        []string
		noRootAllow bool
		code        int
		text        string
	}{
		{"secret-like option", []string{"--private-key", "dummy"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like positional value", []string{"-----BEGIN CERTIFICATE-----"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like root-token", []string{"--root-token=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like unseal-key", []string{"--unseal-key=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like client-token", []string{"--client-token=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like vault-token", []string{"--vault-token=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like api-key", []string{"--api-key=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like jwt-svid", []string{"--jwt-svid=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like private-key", []string{"--private-key=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like password", []string{"--password=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like secret", []string{"--secret=value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like private key heading", []string{"--header=-----BEGIN RSA PRIVATE KEY-----value-not-to-print"}, false, 2,
			"does not accept secret-like CLI arguments"},
		{"secret-like certificate heading", []string{"--header=-----BEGIN CERTIFICATE-----value-not-to-print"}, false, 2,
			"does not accept secret-like CLI arguments"},
		{"secret-like hvs token", []string{"--token=hvs.value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"secret-like hvb token", []string{"--token=hvb.value-not-to-print"}, false, 2, "does not accept secret-like CLI arguments"},
		{"forbidden scope flag", []string{"--scope"}, false, 2, "forbids --scope;"},
		{"equals-form option", []string{"--summary-path=/tmp/x"}, false, 2, "does not accept equals-form options: --summary-path=/tmp/x"},
		{"unknown option", []string{"--bogus"}, false, 2, "unknown argument: --bogus"},
		{"positional argument", []string{"plain"}, false, 2, "unexpected positional argument: plain"},
		{"empty summary path", []string{"--summary-path", ""}, false, 2, "--summary-path requires a value"},
		{"non-root without override", []string{"--status", "--summary-path", fixture.summary}, true, 1,
			"must run as root; use sudo scripts/remote_alpha_operator_healthcheck_tls_renew.sh"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			_ = os.Remove(fixture.summary)
			env := baseEnv
			if row.noRootAllow {
				env = remoteAlphaEnvWithout(baseEnv, "REMOTE_ALPHA_TEST_ALLOW_NON_ROOT")
			}
			output, code := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, env, row.args...)
			assertRemoteAlphaRefusalOnce(t, row.name, output, code, row.code, row.text)
			assertContainsNone(t, row.name, output, "value-not-to-print")
			if _, err := os.Stat(fixture.summary); !os.IsNotExist(err) {
				t.Fatalf("%s: summary written before refusal: %v", row.name, err)
			}
		})
	}
	// A valid certificate does not let execute-renew start mutation either.
	output, code := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, fixture.helperEnv(), "--execute-renew", "--summary-path", fixture.summary)
	if code != 1 || strings.Count(output, "unsupported_signing_topology") != 1 {
		t.Fatalf("valid-certificate execute renew: exit %d, output:\n%s", code, output)
	}
	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "result.status", "fail")
	assertJSONPathEquals(t, summary, "renewal_topology.status", "unsupported")
	for _, path := range []string{fixture.sentinel} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("valid-certificate execute renew touched %s: %v", path, err)
		}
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
			_ = os.Remove(fixture.summary)
			env := remoteAlphaEnvWithout(baseEnv, "PATH")
			env = append(env, "PATH="+remoteAlphaCommandBin(t, row.bin...))
			out, c := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, env, "--status", "--summary-path", fixture.summary)
			assertRemoteAlphaRefusalOnce(t, row.name, out, c, 1, row.want)
			assertPathAbsent(t, fixture.summary)
		})
	}
	missing := filepath.Join(fixture.root, "status-missing-backup")
	env := append(append([]string{}, baseEnv...), "REMOTE_ALPHA_TEST_BACKUP_ROOT="+missing)
	output, code = runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, env, "--status", "--summary-path", filepath.Join(fixture.root, "status-backup.json"))
	if code != 0 {
		t.Fatalf("status with missing backup root: exit %d\n%s", code, output)
	}
	assertPathAbsent(t, missing)
	existing := filepath.Join(fixture.root, "status-existing-backup")
	writeFile(t, filepath.Join(existing, "marker.txt"), []byte("keep\n"), 0o600)
	env = append(append([]string{}, baseEnv...), "REMOTE_ALPHA_TEST_BACKUP_ROOT="+existing)
	output, code = runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, env, "--status", "--summary-path", filepath.Join(fixture.root, "status-backup2.json"))
	if code != 0 {
		t.Fatalf("status with existing backup root: exit %d\n%s", code, output)
	}
	if entries, err := os.ReadDir(existing); err != nil || len(entries) != 1 || entries[0].Name() != "marker.txt" {
		t.Fatalf("status wrote into backup root: entries=%v err=%v", entries, err)
	}
	statusPath := filepath.Join(fixture.root, "operator-status.json")
	checkPath := filepath.Join(fixture.root, "operator-check-only.json")
	statusOut, statusCode := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, baseEnv, "--status", "--summary-path", statusPath)
	checkOut, checkCode := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, baseEnv, "--check-only", "--summary-path", checkPath)
	if statusCode != 0 || checkCode != 0 {
		t.Fatalf("status/check-only codes %d/%d\n%s\n%s", statusCode, checkCode, statusOut, checkOut)
	}
	statusSummary := readJSONMap(t, statusPath)
	checkSummary := readJSONMap(t, checkPath)
	assertJSONPathEquals(t, checkSummary, "mode.name", "status")
	assertJSONPathEquals(t, checkSummary, "mode.non_mutating", true)
	for _, key := range []string{"mode", "result", "certificate", "key_pair", "identity", "verification"} {
		if fmt.Sprint(statusSummary[key]) != fmt.Sprint(checkSummary[key]) {
			t.Fatalf("check-only differs from status in %s", key)
		}
	}
	before, _ := os.ReadDir(fixture.root)
	helpSummary := filepath.Join(fixture.root, "operator-help.json")
	helpOut, helpCode := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, baseEnv, "--help", "--summary-path", helpSummary)
	if helpCode != 0 {
		t.Fatalf("operator help exit %d\n%s", helpCode, helpOut)
	}
	assertContainsAll(t, "operator help", helpOut, "Usage:", "--check-only", "--execute-renew", "--summary-path")
	after, _ := os.ReadDir(fixture.root)
	if len(before) != len(after) {
		t.Fatalf("operator help touched the fixture root: %d entries before, %d after", len(before), len(after))
	}
	t.Run("default mode reads only", func(t *testing.T) {
		path := filepath.Join(fixture.root, "operator-default-mode.json")
		output, code := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, baseEnv, "--summary-path", path)
		if code != 0 {
			t.Fatalf("default mode status: exit %d\n%s", code, output)
		}
		summary := readJSONMap(t, path)
		assertJSONPathEquals(t, summary, "mode.name", "status")
		assertJSONPathEquals(t, summary, "mode.non_mutating", true)
		assertJSONPathEquals(t, summary, "result.status", "pass")
		assertJSONPathEquals(t, summary, "probes.status", "skipped")
		assertJSONPathEquals(t, summary, "probes.reason", "test_skip")
		if entries, err := os.ReadDir(fixture.backupRoot); err != nil || len(entries) != 0 {
			t.Fatalf("default mode wrote backup root: entries=%v err=%v", entries, err)
		}
	})
}

func TestRemoteAlphaOperatorHealthcheckTLSRenewRefusesWorldWritableBackupParent(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
	certPath := filepath.Join(fixture.tlsDir, "operator-client-cert.pem")
	keyPath := filepath.Join(fixture.tlsDir, "operator-client-key.pem")
	certBytes := mustRead(t, certPath)
	keyBytes := mustRead(t, keyPath)
	parent := filepath.Join(fixture.root, "public-parent")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatalf("mkdir parent: %v", err)
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatalf("chmod parent: %v", err)
	}
	backupRoot := filepath.Join(parent, "backup")
	env := remoteAlphaEnvWithout(fixture.helperEnv(), "REMOTE_ALPHA_TEST_BACKUP_ROOT")
	env = append(env, "REMOTE_ALPHA_TEST_BACKUP_ROOT="+backupRoot)
	output, code := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, env,
		"--execute-renew", "--summary-path", fixture.summary)
	assertRemoteAlphaRefusalOnce(t, "world-writable backup parent", output, code, 1,
		"remote alpha output folder:")
	assertContainsAll(t, "world-writable backup parent", output,
		"can be written by its group or others")
	assertContainsNone(t, "world-writable backup parent output", output, "unsupported_signing_topology")
	assertPathAbsent(t, fixture.summary)
	assertPathAbsent(t, fixture.sentinel)
	assertPathAbsent(t, fixture.installLog)
	assertPathAbsent(t, fixture.curlLog)
	assertPathAbsent(t, backupRoot)
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
		t.Fatalf("refused renewal wrote under parent: entries=%v err=%v", entries, err)
	}
	if mustRead(t, certPath) != certBytes || mustRead(t, keyPath) != keyBytes {
		t.Fatalf("refused renewal changed operator TLS material")
	}
}

func TestRemoteAlphaOperatorHealthcheckTLSStatusRequiresMatchingPrivateKey(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
	skip := fixture.helperEnv("REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1")
	keyPath := filepath.Join(fixture.tlsDir, "operator-client-key.pem")
	certPath := filepath.Join(fixture.tlsDir, "operator-client-cert.pem")
	esConfig := mustRead(t, fixture.esConfig)
	writeFile(t, fixture.esConfig, []byte(`{"tls":{}}`), 0o600)
	output, code := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, skip, "--status", "--summary-path", fixture.summary)
	if code != 0 {
		t.Fatalf("no client CA status: exit %d\n%s", code, output)
	}
	check := readJSONMap(t, fixture.summary)["verification"].([]any)[0].(map[string]any)
	assertJSONPathEquals(t, check, "status", "skipped")
	assertJSONPathEquals(t, check, "reason", "no_client_ca_configured")
	writeFile(t, fixture.esConfig, []byte(esConfig), 0o600)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	writeFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	output, code = runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, skip, "--status", "--summary-path", fixture.summary)
	if code != 1 {
		t.Fatalf("mismatched key status: exit %d\n%s", code, output)
	}
	assertContainsAll(t, "mismatched key summary", mustRead(t, fixture.summary), `"matches": false`, "operator certificate and key public keys do not match")
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	output, code = runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, skip, "--status", "--summary-path", fixture.summary)
	if code != 1 {
		t.Fatalf("missing key status: exit %d\n%s", code, output)
	}
	assertContainsAll(t, "missing key summary", mustRead(t, fixture.summary), `"key_exists": false`, "missing_key_file")
	now := time.Now().UTC()
	caPEM, caKey, _ := remoteAlphaGenerateCA(t, now.Add(-48*time.Hour), now.Add(30*24*time.Hour))
	cert, keyPEM := remoteAlphaGenerateOperatorClientLeaf(t, caPEM, caKey,
		[]string{"spiffe://execution.internal/operator/local"}, now.Add(24*time.Hour), now.Add(48*time.Hour))
	writeFile(t, certPath, cert, 0o644)
	writeFile(t, keyPath, keyPEM, 0o600)
	output, code = runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, skip, "--status", "--summary-path", fixture.summary)
	if code != 1 {
		t.Fatalf("not-yet-valid status: exit %d\n%s", code, output)
	}
	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "certificate.not_yet_valid", true)
	assertJSONPathEquals(t, summary, "certificate.status", "fail")
}

func TestRemoteAlphaOperatorHealthcheckTLSStatusRefusesSecretLikeSummary(t *testing.T) {
	t.Parallel()
	for _, row := range []struct {
		name   string
		marker string
	}{
		{"private key heading", "-----BEGIN RSA PRIVATE KEY-----"},
		{"certificate heading", "-----BEGIN CERTIFICATE-----"},
		{"vault token", "hvs.abcdefghijklmnopqrstuvwxyz"},
		{"vault batch token", "hvb.abcdefghijklmnopqrstuvwxyz"},
		{"older vault token", "s.abcdefghijklmnopqrstuvwxyz"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtYWRlLXVwIn0.c2lnbmF0dXJlLW1hZGUtVXA"},
	} {
		row := row
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false,
				"spiffe://execution.internal/operator/local")
			markerDir := filepath.Join(fixture.root, "redact", row.marker)
			certPath := filepath.Join(markerDir, "operator-client-cert.pem")
			keyPath := filepath.Join(markerDir, "operator-client-key.pem")
			certBytes := mustRead(t, filepath.Join(fixture.tlsDir, "operator-client-cert.pem"))
			keyBytes := mustRead(t, filepath.Join(fixture.tlsDir, "operator-client-key.pem"))
			writeFile(t, certPath, []byte(certBytes), 0o644)
			writeFile(t, keyPath, []byte(keyBytes), 0o600)
			summary := filepath.Join(fixture.root, "redact-summary.json")
			output, code := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, fixture.helperEnv(
				"REMOTE_ALPHA_TEST_SKIP_OPERATOR_HEALTHCHECK_TLS_PROBES=1",
				"remote_alpha_operator_healthcheck_tls_expected_operator_cert_path="+certPath,
				"remote_alpha_operator_healthcheck_tls_expected_operator_key_path="+keyPath),
				"--status", "--summary-path", summary)
			assertRemoteAlphaRefusalOnce(t, "secret-like summary", output, code, 1,
				"summary redaction failure: secret-like material detected")
			assertContainsNone(t, "secret-like summary output", output, row.marker)
			if _, err := os.Stat(summary); !os.IsNotExist(err) {
				t.Fatalf("summary with secret-like material was written: %v", err)
			}
		})
	}
}

func TestRemoteAlphaOperatorHealthcheckTLSStatusProbesConfiguredIdentityAndSkipsUnsafeTargets(t *testing.T) {
	t.Parallel()
	fixture := setupRemoteAlphaOperatorHealthcheckTLSFixture(t, false, "spiffe://execution.internal/operator/local")
	certPath := filepath.Join(fixture.tlsDir, "operator-client-cert.pem")
	keyPath := filepath.Join(fixture.tlsDir, "operator-client-key.pem")
	caPath := filepath.Join(fixture.tlsDir, "combined-service-ca-bundle.pem")
	writeFile(t, filepath.Join(fixture.localBin, "curl"), []byte(fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
out=; url=
while [ $# -gt 0 ]; do
  case "$1" in
    -k|--insecure|-L|--location|--location-trusted)
      echo "fake curl: refuses argument $1" >&2
      exit 100;;
    --silent|--show-error|--fail-with-body) shift;;
    --cacert|--cert|--key|--write-out) shift 2;;
    --output) out=$2; shift 2;;
    *) url=$1; shift;;
  esac
done
case "$url" in
  *:9443/health) printf '{"status":"healthy","ready":true}' > "$out"; printf 200;;
  *:9443/v1/executions:contract) printf '{}' > "$out"; printf 200;;
  *) exit 96;;
esac
`, fixture.curlLog)), 0o755)
	env := fixture.helperEnv("PATH=" + fixture.localBin + string(os.PathListSeparator) + os.Getenv("PATH"))
	output, code := runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, env, "--status", "--summary-path", fixture.summary)
	if code != 0 {
		t.Fatalf("status probes failed: exit %d\n%s", code, output)
	}
	summary := readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "probes.status", "pass")
	calls := strings.Split(strings.TrimSpace(mustRead(t, fixture.curlLog)), "\n")
	callPattern := func(outputName, url string) *regexp.Regexp {
		return regexp.MustCompile(
			"^--fail-with-body --silent --show-error" +
				" --cacert " + regexp.QuoteMeta(caPath) +
				" --cert " + regexp.QuoteMeta(certPath) +
				" --key " + regexp.QuoteMeta(keyPath) +
				" --output [^ ]+/" + outputName +
				" --write-out %\\{http_code\\} " +
				regexp.QuoteMeta(url) + "$")
	}
	healthPattern := callPattern("health.out", "https://127.0.0.1:9443/health")
	contractPattern := callPattern("contract.out", "https://127.0.0.1:9443/v1/executions:contract")
	if len(calls) != 2 {
		t.Fatalf("%d curl calls, want 2:\n%s", len(calls), mustRead(t, fixture.curlLog))
	}
	healthSeen := false
	contractSeen := false
	for _, call := range calls {
		if healthPattern.MatchString(call) {
			healthSeen = true
		}
		if contractPattern.MatchString(call) {
			contractSeen = true
		}
	}
	if !healthSeen || !contractSeen {
		t.Fatalf("probe calls = %#v, want exact health and contract calls", calls)
	}
	writeFile(t, fixture.healthEnv, []byte("ES_BASE_URL=https://example.com:9443\n"), 0o600)
	_ = os.Remove(fixture.summary)
	output, code = runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, env, "--status", "--summary-path", fixture.summary)
	if code != 0 {
		t.Fatalf("unsafe-target status failed: exit %d\n%s", code, output)
	}
	summary = readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "probes.status", "skipped")
	for _, raw := range summary["probes"].(map[string]any)["items"].([]any) {
		assertJSONPathEquals(t, raw.(map[string]any), "status", "skipped")
		assertJSONPathEquals(t, raw.(map[string]any), "error", "unsafe_nonlocal_url")
	}
	if got := len(strings.Split(strings.TrimSpace(mustRead(t, fixture.curlLog)), "\n")); got != 2 {
		t.Fatalf("unsafe probe was sent: %d curl calls, want 2", got)
	}
	writeFile(t, fixture.healthEnv, []byte("ES_BASE_URL=http://127.0.0.1:9443\n"), 0o600)
	_ = os.Remove(fixture.summary)
	output, code = runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, env, "--status", "--summary-path", fixture.summary)
	if code != 0 {
		t.Fatalf("http-loopback status failed: exit %d\n%s", code, output)
	}
	summary = readJSONMap(t, fixture.summary)
	assertJSONPathEquals(t, summary, "probes.status", "skipped")
	for _, raw := range summary["probes"].(map[string]any)["items"].([]any) {
		assertJSONPathEquals(t, raw.(map[string]any), "status", "skipped")
		assertJSONPathEquals(t, raw.(map[string]any), "error", "unsafe_nonlocal_url")
	}
	if got := len(strings.Split(strings.TrimSpace(mustRead(t, fixture.curlLog)), "\n")); got != 2 {
		t.Fatalf("http probe was sent: %d curl calls, want 2", got)
	}
	bin := remoteAlphaCommandBin(t, "id", "python3", "openssl", "dirname", "mktemp", "rm")
	_ = os.Remove(fixture.summary)
	output, code = runRemoteAlphaOperatorHealthcheckTLSRenewExit(t, fixture.helperEnv("PATH="+bin), "--status", "--summary-path", fixture.summary)
	if code != 0 {
		t.Fatalf("missing-curl status: exit %d\n%s", code, output)
	}
	assertContainsAll(t, "missing-curl probes", mustRead(t, fixture.summary), `"status": "skipped"`, `"reason": "curl_missing"`, `"items": []`)
}

func remoteAlphaGenerateOperatorClientLeaf(t *testing.T, caPEM []byte, caKey *rsa.PrivateKey, spiffeURIs []string, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	return remoteAlphaGenerateOperatorClientLeafWithSAN(t, caPEM, caKey, spiffeURIs, nil, notBefore, notAfter)
}

// remoteAlphaGenerateOperatorClientLeafWithSAN makes the operator client leaf.
// When rawSAN is set, it is the leaf's subjectAltName extension value as is,
// in place of the DNS name and spiffeURIs. Each edit changes the template
// before the leaf is signed.
func remoteAlphaGenerateOperatorClientLeafWithSAN(t *testing.T, caPEM []byte, caKey *rsa.PrivateKey, spiffeURIs []string, rawSAN []byte, notBefore, notAfter time.Time, edits ...func(*x509.Certificate)) ([]byte, []byte) {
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
		t.Fatalf("generate operator client key: %v", err)
	}
	parsedURIs := make([]*url.URL, 0, len(spiffeURIs))
	for _, spiffeURI := range spiffeURIs {
		parsedURI, err := url.Parse(spiffeURI)
		if err != nil {
			t.Fatalf("parse SPIFFE URI %q: %v", spiffeURI, err)
		}
		parsedURIs = append(parsedURIs, parsedURI)
	}
	template := &x509.Certificate{
		SerialNumber:          remoteAlphaSerial(t),
		Subject:               pkix.Name{CommonName: "client.operator"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"client.operator"},
		URIs:                  parsedURIs,
	}
	if rawSAN != nil {
		template.DNSNames = nil
		template.URIs = nil
		template.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: rawSAN}}
	}
	for _, edit := range edits {
		edit(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create operator client cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func remoteAlphaSerial(t *testing.T) *big.Int {
	t.Helper()
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	return serial
}

func assertJSONProbeUsesRenewedOperatorIdentity(t *testing.T, record map[string]any) {
	t.Helper()
	if record["uses_renewed_operator_identity"] != true {
		t.Fatalf("expected probe to use renewed operator identity, got %#v", record)
	}
	if record["response_body_recorded"] != false {
		t.Fatalf("expected probe response body to stay out of summary, got %#v", record)
	}
}
