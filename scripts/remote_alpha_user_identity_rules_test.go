package scripts_test

// Behavioral tests for user identity helper rules not covered by the existing
// flow and guard suites: input/file/config/registry refusals, CSR/leaf/CA
// profile checks, DER parser strictness, key and backup permissions, failure
// cleanup, read-only status locking, config digest redaction, attention
// thresholds, and clock-skew tolerance.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func mustRuleOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func requireRuleMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	mustRuleOK(t, err)
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %04o, want %04o", path, got, want)
	}
}

func mustRuleECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsaP256Key()
	mustRuleOK(t, err)
	return k
}

func writeRulePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	writeUserIdentityFile(t, path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o644)
}

func newRuleTemplateBox(t *testing.T) *userIdentityBox {
	t.Helper()
	b := newUserIdentityBox(t)
	issued := b.mint("claude")
	b.mustOK(b.caller("install", "--name", "claude", "--cert", issued), "install in template")
	return b
}

// cloneUserIdentityBox copies a read-only template box into t.TempDir() and
// rewrites absolute paths inside the JSON configs and layout so parallel
// subtests each own an isolated box without repeating RSA-3072 key generation.
func cloneUserIdentityBox(t *testing.T, src *userIdentityBox) *userIdentityBox {
	t.Helper()
	dstRoot := t.TempDir()
	rewrite := map[string]bool{"ags.json": true, "es.json": true, "ars.json": true, "egs.json": true, "layout.json": true}
	mustRuleOK(t, filepath.WalkDir(src.root, func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src.root, path)
		if err != nil || rel == "." {
			return err
		}
		base := filepath.Base(rel)
		if base == "systemctl.log" || strings.HasSuffix(base, ".pid") || strings.HasSuffix(base, ".lock") {
			return nil
		}
		target := filepath.Join(dstRoot, rel)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.IsDir() {
			if err := os.MkdirAll(target, info.Mode().Perm()); err != nil {
				return err
			}
			return os.Chmod(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if rewrite[base] {
			data = bytes.ReplaceAll(data, []byte(src.root), []byte(dstRoot))
		}
		if err := os.WriteFile(target, data, info.Mode().Perm()); err != nil {
			return err
		}
		return os.Chmod(target, info.Mode().Perm())
	}))
	dst := *src
	etc := filepath.Join(dstRoot, "etc", "execution-substrate")
	dst.t, dst.root, dst.etc = t, dstRoot, etc
	dst.agsConfig, dst.esConfig = filepath.Join(etc, "ags.json"), filepath.Join(etc, "es.json")
	dst.arsConfig, dst.egsConfig = filepath.Join(etc, "ars.json"), filepath.Join(etc, "egs.json")
	dst.agsCA, dst.esCA = filepath.Join(etc, "tls", "external-client-auth-ca.pem"), filepath.Join(etc, "es-tls", "server-client-ca.pem")
	dst.userCADir, dst.units = filepath.Join(etc, "user-ca"), filepath.Join(dstRoot, "units")
	dst.layout, dst.callers = filepath.Join(dstRoot, "layout.json"), filepath.Join(dstRoot, "callers")
	dst.lock = filepath.Join(dstRoot, "run", "execution-substrate-remote-alpha-user-identity.lock")
	dst.extCAPEM = append([]byte(nil), src.extCAPEM...)
	return &dst
}

func derWrap(tag byte, content []byte) []byte {
	out := []byte{tag}
	switch n := len(content); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

func mustRuleCSR(t *testing.T, key any, cn string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	mustRuleOK(t, err)
	return der
}

func mustRuleCert(t *testing.T, tmpl, parent *x509.Certificate, pub, signer any) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	mustRuleOK(t, err)
	return der
}

func updateRegistryForCACert(t *testing.T, b *userIdentityBox, der, pubDER []byte) {
	t.Helper()
	editUserIdentityFile(t, b.registryPath(), func(s string) string {
		var reg map[string]any
		mustRuleOK(t, json.Unmarshal([]byte(s), &reg))
		caObj := reg["ca"].(map[string]any)
		sum := sha256.Sum256(der)
		caObj["sha256"] = hex.EncodeToString(sum[:])
		if pubDER != nil {
			psum := sha256.Sum256(pubDER)
			caObj["public_key_sha256"] = hex.EncodeToString(psum[:])
		}
		out, err := json.MarshalIndent(reg, "", "  ")
		mustRuleOK(t, err)
		return string(out) + "\n"
	})
}

func signLeafFromBox(t *testing.T, b *userIdentityBox, edit func(*x509.Certificate)) []byte {
	t.Helper()
	ca := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem")))
	caKey := userIdentityPrivateKey(t, filepath.Join(b.userCADir, "ca-key.pem"))
	pub := userIdentityPrivateKey(t, filepath.Join(b.callerDir("claude"), "key.pem")).Public()
	uri, _ := url.Parse("spiffe://execution.internal/user/claude")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "claude"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(60 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, URIs: []*url.URL{uri},
	}
	if edit != nil {
		edit(tmpl)
	}
	return mustRuleCert(t, tmpl, ca, pub, caKey)
}

func validCATemplate(old *x509.Certificate) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(9001), Subject: old.Subject, NotBefore: old.NotBefore, NotAfter: old.NotAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SubjectKeyId: old.SubjectKeyId, PermittedURIDomains: []string{"execution.internal"}, PermittedDNSDomainsCritical: true,
	}
}

type derRefusal struct {
	name string
	der  []byte
	want string
}

func assertCSRRefused(t *testing.T, b *userIdentityBox, cases []derRefusal) {
	t.Helper()
	for _, tc := range cases {
		slug := strings.ReplaceAll(tc.name, " ", "_")
		csrPath, outPath := filepath.Join(b.root, slug+".csr"), filepath.Join(b.root, slug+".crt")
		writeRulePEM(t, csrPath, "CERTIFICATE REQUEST", tc.der)
		before := b.snapshot()
		run := b.box("issue", "--name", "bob", "--csr", csrPath, "--out", outPath, "--apply")
		t.Logf("CSR %s: exit=%d result=%q message=%q", tc.name, run.code, run.result(), run.message())
		if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), tc.want) {
			t.Fatalf("CSR %s: want refused with %q\n%s", tc.name, tc.want, run)
		}
		requireSameUserIdentitySnapshot(t, before, b.snapshot(), "refused CSR "+tc.name)
		if _, err := os.Lstat(outPath); !os.IsNotExist(err) {
			t.Fatalf("refused CSR %s wrote %s", tc.name, outPath)
		}
	}
}

func assertLeafInstallRefused(t *testing.T, b *userIdentityBox, cases []derRefusal) {
	t.Helper()
	for _, tc := range cases {
		certPath := filepath.Join(b.root, strings.ReplaceAll(tc.name, " ", "_")+".crt")
		writeRulePEM(t, certPath, "CERTIFICATE", tc.der)
		before := userIdentityDirDigest(t, b.callerDir("claude"))
		run := b.caller("install", "--name", "claude", "--cert", certPath)
		t.Logf("leaf %s: exit=%d result=%q message=%q", tc.name, run.code, run.result(), run.message())
		if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), tc.want) {
			t.Fatalf("leaf %s: want refused with %q\n%s", tc.name, tc.want, run)
		}
		requireSameUserIdentitySnapshot(t, before, userIdentityDirDigest(t, b.callerDir("claude")), "refused install "+tc.name)
	}
}

func rewriteCertTBS(t *testing.T, certDER []byte, edit func(asn1.RawValue) []byte) []byte {
	t.Helper()
	var outer struct {
		TBS, Alg asn1.RawValue
		Sig      asn1.BitString
	}
	_, err := asn1.Unmarshal(certDER, &outer)
	mustRuleOK(t, err)
	var tbsBody []byte
	for rest := outer.TBS.Bytes; len(rest) > 0; {
		var elem asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &elem)
		mustRuleOK(t, err)
		tbsBody = append(tbsBody, edit(elem)...)
	}
	outer.TBS = asn1.RawValue{FullBytes: derWrap(0x30, tbsBody)}
	out, err := asn1.Marshal(outer)
	mustRuleOK(t, err)
	return out
}

func stripCertExtension(t *testing.T, certDER []byte, targetOID asn1.ObjectIdentifier) []byte {
	t.Helper()
	return rewriteCertTBS(t, certDER, func(elem asn1.RawValue) []byte {
		if elem.Class != asn1.ClassContextSpecific || elem.Tag != 3 {
			return elem.FullBytes
		}
		var exts, kept []pkix.Extension
		_, err := asn1.Unmarshal(elem.Bytes, &exts)
		mustRuleOK(t, err)
		for _, e := range exts {
			if !e.Id.Equal(targetOID) {
				kept = append(kept, e)
			}
		}
		extBytes, err := asn1.Marshal(kept)
		mustRuleOK(t, err)
		return derWrap(0xa3, extBytes)
	})
}

func ruleSubjectDER(t *testing.T, cn string) []byte {
	t.Helper()
	der, err := asn1.Marshal(pkix.Name{CommonName: cn}.ToRDNSequence())
	mustRuleOK(t, err)
	return der
}

func ruleRSAOIDDER() []byte {
	return derWrap(0x06, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01})
}

func ruleRSASigAlgDER() []byte {
	oid := derWrap(0x06, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b})
	return derWrap(0x30, append(oid, 0x05, 0x00))
}

func ruleCSRDER(t *testing.T, subjectDER, spki, sigAlg []byte) []byte {
	t.Helper()
	info := derWrap(0x30, bytes.Join([][]byte{
		derWrap(0x02, []byte{0x00}),
		subjectDER,
		spki,
		derWrap(0xa0, nil),
	}, nil))
	return derWrap(0x30, bytes.Join([][]byte{info, sigAlg, derWrap(0x03, []byte{0x00, 0x01})}, nil))
}

func ruleRSASPKIDER(t *testing.T, params, modulusBody []byte) []byte {
	t.Helper()
	alg := derWrap(0x30, append(ruleRSAOIDDER(), params...))
	key := derWrap(0x30, append(derWrap(0x02, modulusBody), derWrap(0x02, []byte{0x01, 0x00, 0x01})...))
	return derWrap(0x30, append(alg, derWrap(0x03, append([]byte{0x00}, key...))...))
}

func ruleAddCSRTopElement(t *testing.T, csrDER []byte) []byte {
	t.Helper()
	var top asn1.RawValue
	_, err := asn1.Unmarshal(csrDER, &top)
	mustRuleOK(t, err)
	body := append(append([]byte(nil), top.Bytes...), derWrap(0x05, nil)...)
	return derWrap(0x30, body)
}

func ruleAddCSRInfoElement(t *testing.T, csrDER []byte) []byte {
	t.Helper()
	var outer struct {
		Info, Alg asn1.RawValue
		Sig       asn1.BitString
	}
	_, err := asn1.Unmarshal(csrDER, &outer)
	mustRuleOK(t, err)
	body := append(append([]byte(nil), outer.Info.Bytes...), derWrap(0x05, nil)...)
	outer.Info = asn1.RawValue{FullBytes: derWrap(0x30, body)}
	out, err := asn1.Marshal(outer)
	mustRuleOK(t, err)
	return out
}

func certDERBody(t *testing.T, certDER []byte) []byte {
	t.Helper()
	var top asn1.RawValue
	_, err := asn1.Unmarshal(certDER, &top)
	mustRuleOK(t, err)
	return top.Bytes
}

func leafWithBasicConstraints(t *testing.T, b *userIdentityBox, value []byte) []byte {
	t.Helper()
	return signLeafFromBox(t, b, func(c *x509.Certificate) {
		c.BasicConstraintsValid = false
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: value}}
	})
}

type ruleRegistry struct {
	CA         map[string]any   `json:"ca"`
	RetiredCAs []map[string]any `json:"retired_cas"`
}

func ruleReadRegistry(t *testing.T, b *userIdentityBox) ruleRegistry {
	t.Helper()
	var registry ruleRegistry
	mustRuleOK(t, json.Unmarshal(mustReadUserIdentityFile(t, b.registryPath()), &registry))
	return registry
}

// TestUserIdentityRuleRefusalsOnFilesConfigsAndModes verifies pre-change
// refusals across box and caller modes: non-regular and oversized files,
// malformed config/registry structures, permissions, command validation,
// missing CA prerequisites, revoked-name reissue, retired CA key reuse,
// request leftovers, and caller URL/server-CA checks.
func TestUserIdentityRuleRefusalsOnFilesConfigsAndModes(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	template := newRuleTemplateBox(t)
	csrBytes := mustReadUserIdentityFile(t, filepath.Join(template.callerDir("claude"), "request.csr"))

	type ruleRefusal struct {
		name      string
		prepare   func(t *testing.T, b *userIdentityBox) []string
		wantCode  int
		wantText  string
		callerCmd bool
	}
	const fifoCSRRefusalRow = "FIFO at CSR path is refused without blocking"
	timeouts := map[string]time.Duration{fifoCSRRefusalRow: 60 * time.Second}
	cases := []ruleRefusal{
		{fifoCSRRefusalRow, func(t *testing.T, b *userIdentityBox) []string {
			fifo := filepath.Join(b.root, "named.fifo")
			mustRuleOK(t, syscall.Mkfifo(fifo, 0o600))
			return []string{"issue", "--name", "bob", "--csr", fifo, "--out", filepath.Join(b.root, "bob.crt"), "--apply"}
		}, 1, "is not a regular file", false},
		{"oversized CSR above 16 KiB limit is refused", func(t *testing.T, b *userIdentityBox) []string {
			bigCSR := filepath.Join(b.root, "big.csr")
			writeUserIdentityFile(t, bigCSR, append(append([]byte(nil), csrBytes...), bytes.Repeat([]byte(" "), 17*1024)...), 0o644)
			return []string{"issue", "--name", "bob", "--csr", bigCSR, "--out", filepath.Join(b.root, "bob.crt"), "--apply"}
		}, 1, "is larger than 16384 bytes", false},
		{"non-list security.namespace_issuers is refused", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) { doc["security"].(map[string]any)["namespace_issuers"] = map[string]any{} })
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "security.namespace_issuers is not a list", false},
		{"non-object admission_policy.workload_grants is refused", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) { doc["admission_policy"] = map[string]any{"workload_grants": []any{}} })
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "admission_policy.workload_grants is not an object", false},
		{"non-object admission_policy is refused", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) { doc["admission_policy"] = []any{} })
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "admission_policy is not an object", false},
		{"workload grant rules that are not a list are refused", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) {
				doc["admission_policy"] = map[string]any{"workload_grants": map[string]any{"rules": map[string]any{}}}
			})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "workload_grants.rules is not a list", false},
		{"workload grant rule that is not an object is refused", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) {
				doc["admission_policy"] = map[string]any{"workload_grants": map[string]any{"rules": []any{"not-an-object"}}}
			})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "is not an object with string principals", false},
		{"workload grant rule with non-string caller is refused", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) {
				doc["admission_policy"] = map[string]any{"workload_grants": map[string]any{"rules": []any{map[string]any{"caller_principal": 42}}}}
			})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "not an object with string principals", false},
		{"workload grant rule with non-string publisher is refused", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) {
				doc["admission_policy"] = map[string]any{"workload_grants": map[string]any{"rules": []any{map[string]any{"publisher_principal": 42}}}}
			})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "not an object with string principals", false},
		{"empty client CA file with zero certificates is refused", func(t *testing.T, b *userIdentityBox) []string {
			writeUserIdentityFile(t, b.agsCA, []byte("\n"), 0o640)
			writeUserIdentityFile(t, b.esCA, []byte("\n"), 0o640)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "holds no certificate", false},
		{"non-canonical PEM formatting in ca-cert.pem is refused", func(t *testing.T, b *userIdentityBox) []string {
			p := filepath.Join(b.userCADir, "ca-cert.pem")
			writeUserIdentityFile(t, p, append(mustReadUserIdentityFile(t, p), '\n'), 0o644)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "not in canonical PEM form", false},
		{"registry.json with group-readable mode 0640 is refused", func(t *testing.T, b *userIdentityBox) []string {
			mustRuleOK(t, os.Chmod(b.registryPath(), 0o640))
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "must have mode 0600", false},
		{"registry with wrong schema_version is refused", func(t *testing.T, b *userIdentityBox) []string {
			editUserIdentityFile(t, b.registryPath(), func(s string) string {
				return mustReplaceOnce(t, s, "user-identity.registry.v1", "user-identity.registry.wrong")
			})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "does not match this helper's schema", false},
		{"registry with invalid name state is refused", func(t *testing.T, b *userIdentityBox) []string {
			editUserIdentityFile(t, b.registryPath(), func(s string) string { return mustReplaceOnce(t, s, `"state": "active"`, `"state": "paused"`) })
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "has a malformed entry for 'claude'", false},
		{"missing or non-executable systemctl binary is refused", func(t *testing.T, b *userIdentityBox) []string {
			fields := b.layoutFields()
			fields["systemctl_bin"] = filepath.Join(b.root, "no-such-systemctl")
			b.writeLayout(fields)
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "is missing or not executable", false},
		{"missing openssl binary is refused for box modes", func(t *testing.T, b *userIdentityBox) []string {
			fields := b.layoutFields()
			fields["openssl_bin"] = filepath.Join(b.root, "no-such-openssl-host")
			b.writeLayout(fields)
			return []string{"status"}
		}, 1, "no-such-openssl-host is missing or not executable", false},
		{"missing openssl binary is refused for caller modes", func(t *testing.T, b *userIdentityBox) []string {
			fields := b.layoutFields()
			fields["openssl_bin"] = filepath.Join(b.root, "no-such-openssl-caller")
			b.writeLayout(fields)
			return []string{"request", "--name", "bob"}
		}, 1, "no-such-openssl-caller is missing or not executable", true},
		{"relative command path is refused", func(t *testing.T, b *userIdentityBox) []string {
			writeUserIdentityFile(t, filepath.Join(b.root, "relative-openssl"), []byte("#!/bin/sh\n"), 0o755)
			fields := b.layoutFields()
			fields["openssl_bin"] = "relative-openssl"
			b.writeLayout(fields)
			return []string{"status"}
		}, 1, "relative-openssl is missing or not executable", false},
		{"empty bootstrap_issuer_common_name is refused by allow", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.agsConfig, func(doc map[string]any) { doc["security"].(map[string]any)["bootstrap_issuer_common_name"] = "   " })
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "AGS security.bootstrap_issuer_common_name is empty", false},
		{"empty bootstrap_issuer_common_name at ES is refused by allow", func(t *testing.T, b *userIdentityBox) []string {
			handEditUserIdentityConfig(t, b.esConfig, func(doc map[string]any) { doc["security"].(map[string]any)["bootstrap_issuer_common_name"] = "" })
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "ES security.bootstrap_issuer_common_name is empty", false},
		{"allow while another run holds a shared lock", func(t *testing.T, b *userIdentityBox) []string {
			fd, err := syscall.Open(b.lock, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC, 0o600)
			mustRuleOK(t, err)
			t.Cleanup(func() { _ = syscall.Close(fd) })
			mustRuleOK(t, syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB))
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "another run of this helper", false},
		{"user-ca/backups open to others is refused", func(t *testing.T, b *userIdentityBox) []string {
			mustRuleOK(t, os.Chmod(filepath.Join(b.userCADir, "backups"), 0o755))
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "with mode 0700", false},
		{"init-ca --replace before init-ca refuses", func(t *testing.T, b *userIdentityBox) []string {
			mustRuleOK(t, os.RemoveAll(b.userCADir))
			return []string{"init-ca", "--replace", "--apply"}
		}, 1, "run init-ca without --replace", false},
		{"issue refuses a revoked name under an active CA", func(t *testing.T, b *userIdentityBox) []string {
			b.mustOK(b.box("revoke", "--name", "claude", "--apply"), "revoke")
			csrPath := filepath.Join(b.root, "revoked.csr")
			writeRulePEM(t, csrPath, "CERTIFICATE REQUEST", mustRuleCSR(t, mustRuleECKey(t), "claude"))
			return []string{"issue", "--name", "claude", "--csr", csrPath, "--out", filepath.Join(b.root, "revoked.crt"), "--apply"}
		}, 1, "user/claude was revoked; names are never reused", false},
		{"issue refuses a relative --out path", func(t *testing.T, b *userIdentityBox) []string {
			return []string{"issue", "--name", "bob", "--csr", filepath.Join(b.callerDir("claude"), "request.csr"), "--out", "relative.crt", "--apply"}
		}, 2, "--csr and --out must be absolute paths", false},
		{"issue refuses a relative --csr path", func(t *testing.T, b *userIdentityBox) []string {
			return []string{"issue", "--name", "bob", "--csr", "relative.csr", "--out", filepath.Join(b.root, "bob.crt"), "--apply"}
		}, 2, "--csr and --out must be absolute paths", false},
		{"issue refuses --out inside a nonexistent directory", func(t *testing.T, b *userIdentityBox) []string {
			csrPath := filepath.Join(b.root, "bob.csr")
			writeRulePEM(t, csrPath, "CERTIFICATE REQUEST", mustRuleCSR(t, mustRuleECKey(t), "bob"))
			return []string{"issue", "--name", "bob", "--csr", csrPath, "--out", filepath.Join(b.root, "missing-dir", "bob.crt"), "--apply"}
		}, 1, "is not a directory", false},
		{"issue refuses --out whose directory is a symlink", func(t *testing.T, b *userIdentityBox) []string {
			target := filepath.Join(b.root, "out-target")
			mustRuleOK(t, os.Mkdir(target, 0o700))
			link := filepath.Join(b.root, "out-link")
			mustRuleOK(t, os.Symlink(target, link))
			csrPath := filepath.Join(b.root, "symlink-out.csr")
			writeRulePEM(t, csrPath, "CERTIFICATE REQUEST", mustRuleCSR(t, mustRuleECKey(t), "bob"))
			return []string{"issue", "--name", "bob", "--csr", csrPath, "--out", filepath.Join(link, "bob.crt"), "--apply"}
		}, 1, "is not a directory", false},
		{"issue refuses a CSR reusing a retired CA public key", func(t *testing.T, b *userIdentityBox) []string {
			retiredKey := mustRuleECKey(t)
			pubDER, err := x509.MarshalPKIXPublicKey(&retiredKey.PublicKey)
			mustRuleOK(t, err)
			pubSum := sha256.Sum256(pubDER)
			editUserIdentityFile(t, b.registryPath(), func(s string) string {
				var reg map[string]any
				mustRuleOK(t, json.Unmarshal([]byte(s), &reg))
				reg["retired_cas"] = []any{map[string]any{"sha256": strings.Repeat("1", 64), "public_key_sha256": hex.EncodeToString(pubSum[:]), "retired_at": "2026-01-01T00:00:00Z"}}
				out, _ := json.MarshalIndent(reg, "", "  ")
				return string(out) + "\n"
			})
			csrPath := filepath.Join(b.root, "retired-key.csr")
			writeRulePEM(t, csrPath, "CERTIFICATE REQUEST", mustRuleCSR(t, retiredKey, "bob"))
			return []string{"issue", "--name", "bob", "--csr", csrPath, "--out", filepath.Join(b.root, "bob.crt"), "--apply"}
		}, 1, "already used by the CA or an earlier certificate", false},
		{"issue refuses a CSR reusing the current CA key", func(t *testing.T, b *userIdentityBox) []string {
			caKey := userIdentityPrivateKey(t, filepath.Join(b.userCADir, "ca-key.pem"))
			csrPath := filepath.Join(b.root, "current-ca-key.csr")
			writeRulePEM(t, csrPath, "CERTIFICATE REQUEST", mustRuleCSR(t, caKey, "bob"))
			return []string{"issue", "--name", "bob", "--csr", csrPath, "--out", filepath.Join(b.root, "bob.crt"), "--apply"}
		}, 1, "already used by the CA or an earlier certificate", false},
		{"revoke before init-ca refuses", func(t *testing.T, b *userIdentityBox) []string {
			mustRuleOK(t, os.RemoveAll(b.userCADir))
			return []string{"revoke", "--name", "claude", "--apply"}
		}, 1, "the user CA does not exist", false},
		{"user-ca directory readable by group/others (0755) is refused", func(t *testing.T, b *userIdentityBox) []string {
			mustRuleOK(t, os.Chmod(b.userCADir, 0o755))
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, "with mode 0700", false},
		{"request --renew refuses when pending/ already exists", func(t *testing.T, b *userIdentityBox) []string {
			mustRuleOK(t, os.Mkdir(filepath.Join(b.callerDir("claude"), "pending"), 0o700))
			return []string{"request", "--name", "claude", "--renew"}
		}, 1, "a renewal is pending", true},
		{"request refuses leftover request.csr without key.pem", func(t *testing.T, b *userIdentityBox) []string {
			dir := b.callerDir("leftover")
			mustRuleOK(t, os.MkdirAll(dir, 0o700))
			writeUserIdentityFile(t, filepath.Join(dir, "request.csr"), csrBytes, 0o644)
			return []string{"request", "--name", "leftover"}
		}, 1, "exists without a key", true},
		{"request refuses leftover cert.pem without key.pem", func(t *testing.T, b *userIdentityBox) []string {
			dir := b.callerDir("leftover")
			mustRuleOK(t, os.MkdirAll(dir, 0o700))
			writeUserIdentityFile(t, filepath.Join(dir, "cert.pem"), mustReadUserIdentityFile(t, filepath.Join(b.callerDir("claude"), "cert.pem")), 0o644)
			return []string{"request", "--name", "leftover"}
		}, 1, "exists without a key", true},
		{"check --url refuses non-https URL", func(t *testing.T, _ *userIdentityBox) []string {
			return []string{"check", "--name", "claude", "--url", "http://127.0.0.1:8443"}
		}, 2, "must be https://<host>:<port>", true},
		{"check --url refuses URL with path suffix", func(t *testing.T, _ *userIdentityBox) []string {
			return []string{"check", "--name", "claude", "--url", "https://127.0.0.1:8443/v1"}
		}, 2, "must be https://<host>:<port>", true},
		{"check --url refuses when no server CA is installed or passed", func(t *testing.T, _ *userIdentityBox) []string {
			return []string{"check", "--name", "claude", "--url", "https://127.0.0.1:8443"}
		}, 1, "no server CA", true},
		{"check --url accepts a closing slash", func(t *testing.T, _ *userIdentityBox) []string {
			return []string{"check", "--name", "claude", "--url", "https://127.0.0.1:8443/"}
		}, 1, "no server CA", true},
		{"check --url refuses a port that is no number", func(t *testing.T, _ *userIdentityBox) []string {
			return []string{"check", "--name", "claude", "--url", "https://127.0.0.1:notaport"}
		}, 2, "--url is not a valid URL", true},
	}

	for _, address := range []string{
		"https://127.0.0.1", "https://caller@127.0.0.1:8443", "https://:secret@127.0.0.1:8443",
		"https://127.0.0.1:8443?a=b", "https://127.0.0.1:8443#a", "https://:8443",
	} {
		cases = append(cases, ruleRefusal{"check --url refuses " + address, func(*testing.T, *userIdentityBox) []string {
			return []string{"check", "--name", "claude", "--url", address}
		}, 2, "must be https://<host>:<port>", true})
	}
	type object = map[string]any
	for _, registry := range []struct {
		name, want string
		edit       func(registry object)
	}{
		{"of another trust domain", "does not match this helper's schema", func(r object) { r["trust_domain"] = "other.internal" }},
		{"of another path namespace", "does not match this helper's schema", func(r object) { r["path_namespace"] = "people" }},
		{"for another CA key", "does not match this helper's schema", func(r object) { r["ca"].(object)["public_key_sha256"] = strings.Repeat("0", 64) }},
		{"whose retired CAs are not a list", "does not match this helper's schema", func(r object) { r["retired_cas"] = object{} }},
		{"with a retired CA without its key digest", "does not match this helper's schema", func(r object) { r["retired_cas"] = []any{object{"sha256": strings.Repeat("1", 64)}} }},
		{"whose events are not a list", "does not match this helper's schema", func(r object) { r["events"] = object{} }},
		{"with a name of another form", "has a malformed entry for 'Claude/x'", func(r object) { r["names"].(object)["Claude/x"] = r["names"].(object)["claude"] }},
		{"with a name whose certificates are not a list", "has a malformed entry for 'claude'", func(r object) { r["names"].(object)["claude"].(object)["certificates"] = object{} }},
		{"with a pending restart of another unit", "has a malformed entry for 'claude'", func(r object) { r["names"].(object)["claude"].(object)["pending_restarts"] = []any{"nomad.service"} }},
	} {
		cases = append(cases, ruleRefusal{"registry " + registry.name + " is refused", func(t *testing.T, b *userIdentityBox) []string {
			editUserIdentityFile(t, b.registryPath(), func(s string) string {
				var reg object
				mustRuleOK(t, json.Unmarshal([]byte(s), &reg))
				registry.edit(reg)
				out, err := json.Marshal(reg)
				mustRuleOK(t, err)
				return string(out)
			})
			return []string{"allow", "--name", "claude", "--apply"}
		}, 1, registry.want, false})
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := cloneUserIdentityBox(t, template)
			args := tc.prepare(t, b)
			beforeBox, beforeCallers := b.snapshot(), userIdentityDirDigest(t, b.callers)
			b.clearSystemctlLog()
			var run userIdentityRun
			if timeout := timeouts[tc.name]; timeout > 0 {
				run = b.runWithin(timeout, tc.callerCmd, args...)
				if run.timedOut {
					t.Fatalf("the tool waited for the pipe for %s without refusing the FIFO at the CSR path", timeout)
				}
			} else if tc.callerCmd {
				run = b.caller(args...)
			} else {
				run = b.box(args...)
			}
			t.Logf("refusal: exit=%d result=%q message=%q", run.code, run.result(), run.message())
			if run.code != tc.wantCode || run.result() != "refused" || !strings.Contains(run.message(), tc.wantText) {
				t.Fatalf("want exit %d refused containing %q\n%s", tc.wantCode, tc.wantText, run)
			}
			requireSameUserIdentitySnapshot(t, beforeBox, b.snapshot(), "refused run box state")
			requireSameUserIdentitySnapshot(t, beforeCallers, userIdentityDirDigest(t, b.callers), "refused run caller state")
			if r := b.restarts(); len(r) != 0 {
				t.Fatalf("refused run restarted %v", r)
			}
		})
	}
}

// TestUserIdentityRuleCSRAndCertificateProfiles covers CSR, leaf, and CA
// profile checks not exercised by existing tests: CSR version, RSA upper bound
// (> 8192 bits), Ed25519 refusal, leaf version and criticality, and CA
// subject, self-issue, key size, signature algorithm, keyUsage criticality and
// bits, nameConstraints criticality, missing SKI, and extra extensions.
func TestUserIdentityRuleCSRAndCertificateProfiles(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	template := newRuleTemplateBox(t)

	t.Run("CSR profile refusals", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		badVersionDER := append([]byte(nil), mustRuleCSR(t, mustRuleECKey(t), "bob")...)
		vIdx := bytes.Index(badVersionDER, []byte{0x02, 0x01, 0x00})
		if vIdx < 0 {
			t.Fatal("cannot locate CSR version 0")
		}
		badVersionDER[vIdx+2] = 0x01

		hugeMod := make([]byte, 1026)
		hugeMod[0], hugeMod[1], hugeMod[len(hugeMod)-1] = 0x00, 0x80, 0x01
		rsaPub := derWrap(0x30, append(derWrap(0x02, hugeMod), derWrap(0x02, []byte{0x01, 0x00, 0x01})...))
		rsaOID := derWrap(0x06, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01})
		spki := derWrap(0x30, append(derWrap(0x30, append(rsaOID, 0x05, 0x00)), derWrap(0x03, append([]byte{0x00}, rsaPub...))...))
		subjDER, err := asn1.Marshal(pkix.Name{CommonName: "bob"}.ToRDNSequence())
		mustRuleOK(t, err)
		cri := derWrap(0x30, bytes.Join([][]byte{derWrap(0x02, []byte{0x00}), subjDER, spki, derWrap(0xa0, nil)}, nil))
		sigAlg := derWrap(0x30, append(derWrap(0x06, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b}), 0x05, 0x00))
		hugeRSADER := derWrap(0x30, bytes.Join([][]byte{cri, sigAlg, derWrap(0x03, []byte{0x00, 0x01})}, nil))

		_, edPriv, err := ed25519.GenerateKey(rand.Reader)
		mustRuleOK(t, err)
		mod8192 := make([]byte, 1025)
		mod8192[0], mod8192[1], mod8192[len(mod8192)-1] = 0x00, 0x80, 0x01
		csr8192 := ruleCSRDER(t, ruleSubjectDER(t, "bob"), ruleRSASPKIDER(t, []byte{0x05, 0x00}, mod8192), ruleRSASigAlgDER())
		mod8199 := make([]byte, 1026)
		mod8199[0], mod8199[1], mod8199[len(mod8199)-1] = 0x00, 0x40, 0x01
		csr8199 := ruleCSRDER(t, ruleSubjectDER(t, "bob"), ruleRSASPKIDER(t, []byte{0x05, 0x00}, mod8199), ruleRSASigAlgDER())
		assertCSRRefused(t, b, []derRefusal{
			{"version != 0", badVersionDER, "CSR version is not 1"},
			{"RSA key over 8192 bits", hugeRSADER, "3072 to 8192 bits"},
			{"RSA key of 8199 bits", csr8199, "3072 to 8192 bits"},
			{"RSA key of 8192 bits passes the size rule", csr8192, "self-signature does not verify"},
			{"Ed25519 key algorithm", mustRuleCSR(t, edPriv, "bob"), "use RSA or EC"},
		})
	})

	t.Run("leaf version and extension criticality refusals", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		v2DER := signLeafFromBox(t, b, nil)
		idx := bytes.Index(v2DER, []byte{0xa0, 0x03, 0x02, 0x01, 0x02})
		if idx < 0 {
			t.Fatal("cannot locate X.509 v3 tag")
		}
		v2DER[idx+4] = 0x01
		nonCritBCDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			c.BasicConstraintsValid = false
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: false, Value: []byte{0x30, 0x00}}}
		})
		nonCritKUDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			c.KeyUsage = 0
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: false, Value: []byte{0x03, 0x02, 0x07, 0x80}}}
		})
		caExplicitDER := leafWithBasicConstraints(t, b, derWrap(0x30, []byte{0x01, 0x01, 0x00}))
		bcExtraValue := derWrap(0x30, bytes.Join([][]byte{
			derWrap(0x01, []byte{0xff}),
			derWrap(0x02, []byte{0x00}),
			derWrap(0x02, []byte{0x00}),
		}, nil))
		bcExtraDER := leafWithBasicConstraints(t, b, bcExtraValue)
		assertLeafInstallRefused(t, b, []derRefusal{
			{"non-v3 certificate", v2DER, "not an X.509 v3 certificate"},
			{"non-critical basicConstraints", nonCritBCDER, "basic constraints missing or not critical"},
			{"non-critical keyUsage", nonCritKUDER, "key usage missing or not critical"},
			{"basicConstraints cA is not DER TRUE", caExplicitDER, "cA is not DER TRUE"},
			{"basicConstraints has one element too many", bcExtraDER, "bad BasicConstraints"},
		})
	})

	caCases := []struct {
		name   string
		makeCA func(t *testing.T, b *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte)
		want   string
	}{
		{"CA wrong subject CN", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.Subject = pkix.Name{Organization: []string{"Execution Substrate"}, CommonName: "Wrong User CA"}
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "subject is"},
		{"CA wrong organization", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.Subject = pkix.Name{Organization: []string{"Other"}, CommonName: old.Subject.CommonName}
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "subject is"},
		{"CA not self-issued", func(t *testing.T, b *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			return mustRuleCert(t, validCATemplate(old), b.extCA, &caKey.PublicKey, b.extCAKey), nil
		}, "not self-issued"},
		{"CA with RSA-2048 key instead of RSA-3072", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, _ *rsa.PrivateKey) ([]byte, []byte) {
			smallKey, err := rsa.GenerateKey(rand.Reader, 2048)
			mustRuleOK(t, err)
			tmpl := validCATemplate(old)
			pubDER, err := x509.MarshalPKIXPublicKey(&smallKey.PublicKey)
			mustRuleOK(t, err)
			return mustRuleCert(t, tmpl, tmpl, &smallKey.PublicKey, smallKey), pubDER
		}, "want RSA-3072"},
		{"CA signed with SHA-384 instead of SHA-256", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.SignatureAlgorithm = x509.SHA384WithRSA
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "not signed with sha256WithRSAEncryption"},
		{"CA non-critical keyUsage", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.KeyUsage = 0
			tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: false, Value: []byte{0x03, 0x02, 0x01, 0x06}}}
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "key usage missing or not critical"},
		{"CA keyUsage missing cRLSign", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.KeyUsage = x509.KeyUsageCertSign
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "key usage is not exactly keyCertSign, cRLSign"},
		{"CA keyUsage missing keyCertSign", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.KeyUsage = x509.KeyUsageCRLSign
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "key usage is not exactly keyCertSign, cRLSign"},
		{"CA keyUsage with digitalSignature too", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.KeyUsage |= x509.KeyUsageDigitalSignature
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "key usage is not exactly keyCertSign, cRLSign"},
		{"CA non-critical basicConstraints", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.MaxPathLenZero = false, false, false
			tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00}}}
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "basic constraints missing or not critical"},
		{"CA nameConstraints with an excluded part too", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.ExcludedURIDomains = []string{"other.internal"}
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "name constraints do not permit exactly"},
		{"CA non-critical nameConstraints", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.PermittedDNSDomainsCritical = false
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "name constraints missing or not critical"},
		{"CA missing subjectKeyIdentifier", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			return stripCertExtension(t, mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), asn1.ObjectIdentifier{2, 5, 29, 14}), nil
		}, "subject key identifier missing"},
		{"CA unexpected extension", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{0x05, 0x00}}}
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "unexpected extensions"},
		{"CA nameConstraints with a minimum", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.PermittedURIDomains, tmpl.PermittedDNSDomainsCritical = nil, false
			uri := derWrap(0x86, []byte("execution.internal"))
			minimum := derWrap(0xa0, derWrap(0x02, []byte{0x00}))
			subtree := derWrap(0x30, append(append([]byte(nil), uri...), minimum...))
			value := derWrap(0x30, derWrap(0xa0, subtree))
			tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: value}}
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "GeneralSubtree with minimum or maximum"},
		{"CA nameConstraints with a maximum", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, caKey *rsa.PrivateKey) ([]byte, []byte) {
			tmpl := validCATemplate(old)
			tmpl.PermittedURIDomains, tmpl.PermittedDNSDomainsCritical = nil, false
			uri := derWrap(0x86, []byte("execution.internal"))
			maximum := derWrap(0x81, []byte{0x01})
			subtree := derWrap(0x30, append(append([]byte(nil), uri...), maximum...))
			value := derWrap(0x30, derWrap(0xa0, subtree))
			tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 30}, Critical: true, Value: value}}
			return mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey), nil
		}, "GeneralSubtree with minimum or maximum"},
		{"CA with an RSA-4096 key larger than wanted", func(t *testing.T, _ *userIdentityBox, old *x509.Certificate, _ *rsa.PrivateKey) ([]byte, []byte) {
			largeKey, err := rsa.GenerateKey(rand.Reader, 4096)
			mustRuleOK(t, err)
			tmpl := validCATemplate(old)
			pubDER, err := x509.MarshalPKIXPublicKey(&largeKey.PublicKey)
			mustRuleOK(t, err)
			return mustRuleCert(t, tmpl, tmpl, &largeKey.PublicKey, largeKey), pubDER
		}, "want RSA-3072"},
	}

	for _, tc := range caCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := cloneUserIdentityBox(t, template)
			certPath := filepath.Join(b.userCADir, "ca-cert.pem")
			old := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, certPath))
			caKey := userIdentityPrivateKey(t, filepath.Join(b.userCADir, "ca-key.pem"))
			der, pubDER := tc.makeCA(t, b, old, caKey)
			writeRulePEM(t, certPath, "CERTIFICATE", der)
			updateRegistryForCACert(t, b, der, pubDER)
			before := b.snapshot()
			run := b.box("allow", "--name", "claude", "--apply")
			t.Logf("CA %s: exit=%d result=%q message=%q", tc.name, run.code, run.result(), run.message())
			if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), tc.want) {
				t.Fatalf("CA %s: want refused with %q\n%s", tc.name, tc.want, run)
			}
			requireSameUserIdentitySnapshot(t, before, b.snapshot(), "refused CA "+tc.name)
		})
	}
}

// TestUserIdentityRuleDEREncodingChecks feeds strict DER violations into CSR
// and certificate inputs so each ASN.1 parser guard is verified end to end.
func TestUserIdentityRuleDEREncodingChecks(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	template := newRuleTemplateBox(t)
	csrBlock, _ := pem.Decode(mustReadUserIdentityFile(t, filepath.Join(template.callerDir("claude"), "request.csr")))

	t.Run("malformed CSR DER encodings", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		badOIDSubj := derWrap(0x30, derWrap(0x31, derWrap(0x30, append(derWrap(0x06, []byte{0x55, 0x04, 0x80, 0x03}), derWrap(0x0c, []byte("bob"))...))))
		badOIDCSR := derWrap(0x30, bytes.Join([][]byte{
			derWrap(0x30, bytes.Join([][]byte{derWrap(0x02, []byte{0x00}), badOIDSubj, derWrap(0x30, nil), derWrap(0xa0, nil)}, nil)),
			derWrap(0x30, derWrap(0x06, []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b})),
			derWrap(0x03, []byte{0x00, 0x01}),
		}, nil))
		leadingZeroDER := append([]byte{0x30, 0x82, 0x00, 0x80}, make([]byte, 0x80)...)
		goodCSR := mustRuleCSR(t, mustRuleECKey(t), "bob")
		spkiAlg := derWrap(0x30, append(ruleRSAOIDDER(), 0x05, 0x00))
		unusedBitsSPKI := derWrap(0x30, append(spkiAlg, derWrap(0x03, []byte{0x01})...))
		unusedBitsCSR := ruleCSRDER(t, ruleSubjectDER(t, "bob"), unusedBitsSPKI, ruleRSASigAlgDER())
		missingParamsSPKI := ruleRSASPKIDER(t, nil, []byte{0x01})
		wrongTagParamsSPKI := ruleRSASPKIDER(t, derWrap(0x02, nil), []byte{0x01})
		nonEmptyNULLParamsSPKI := ruleRSASPKIDER(t, derWrap(0x05, []byte{0x00}), []byte{0x01})
		paramsCSR := func(spki []byte) []byte {
			return ruleCSRDER(t, ruleSubjectDER(t, "bob"), spki, ruleRSASigAlgDER())
		}
		assertCSRRefused(t, b, []derRefusal{
			{"indefinite length", []byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}, "indefinite length is not DER"},
			{"non-minimal length", []byte{0x30, 0x81, 0x02, 0x05, 0x00}, "length is not minimally encoded"},
			{"length with a leading zero byte", leadingZeroDER, "length is not minimally encoded"},
			{"multi-byte tag", []byte{0x3f, 0x00}, "multi-byte tags are not supported"},
			{"trailing data", append(append([]byte(nil), csrBlock.Bytes...), 0x05, 0x00), "trailing data after the outer element"},
			{"non-minimal OID arc", badOIDCSR, "OID arc is not minimally encoded"},
			{"public key BIT STRING with unused bits", unusedBitsCSR, "public key BIT STRING has unused bits"},
			{"RSA key with no parameters", paramsCSR(missingParamsSPKI), "RSA key parameters must be NULL"},
			{"RSA key parameters with a non-NULL tag", paramsCSR(wrongTagParamsSPKI), "RSA key parameters must be NULL"},
			{"RSA key parameters of NULL with content", paramsCSR(nonEmptyNULLParamsSPKI), "RSA key parameters must be NULL"},
			{"one extra top-level element", ruleAddCSRTopElement(t, goodCSR), "bad CertificationRequest"},
			{"one extra CertificationRequestInfo element", ruleAddCSRInfoElement(t, goodCSR), "bad CertificationRequestInfo"},
		})
	})

	t.Run("malformed certificate DER encodings", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		badCritDER := signLeafFromBox(t, b, nil)
		bcCrit := []byte{0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff}
		idx := bytes.Index(badCritDER, bcCrit)
		if idx < 0 {
			t.Fatal("cannot locate critical basicConstraints in leaf")
		}
		badCritDER[idx+len(bcCrit)-1] = 0x00

		dupExtDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			ext := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 7}, Value: []byte{0x05, 0x00}}
			c.ExtraExtensions = []pkix.Extension{ext, ext}
		})
		unusedKUDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			c.KeyUsage = 0
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x02, 0x07, 0x81}}}
		})
		inserted := false
		uniqDER := rewriteCertTBS(t, signLeafFromBox(t, b, nil), func(elem asn1.RawValue) []byte {
			if elem.Class == asn1.ClassContextSpecific && elem.Tag == 3 && !inserted {
				inserted = true
				return append([]byte{0x81, 0x02, 0x00, 0xaa}, elem.FullBytes...)
			}
			return elem.FullBytes
		})
		mismatchAlgDER := signLeafFromBox(t, b, nil)
		sha256RSA := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b}
		lastIdx := bytes.LastIndex(mismatchAlgDER, sha256RSA)
		if lastIdx <= bytes.Index(mismatchAlgDER, sha256RSA) {
			t.Fatal("cannot locate distinct outer signatureAlgorithm OID")
		}
		mismatchAlgDER[lastIdx+len(sha256RSA)-1] = 0x0c
		subjectUniqDER := rewriteCertTBS(t, signLeafFromBox(t, b, nil), func(elem asn1.RawValue) []byte {
			if elem.Class == asn1.ClassContextSpecific && elem.Tag == 3 {
				return append([]byte{0x82, 0x02, 0x00, 0xaa}, elem.FullBytes...)
			}
			return elem.FullBytes
		})
		unknownFieldDER := rewriteCertTBS(t, signLeafFromBox(t, b, nil), func(elem asn1.RawValue) []byte {
			if elem.Class == asn1.ClassContextSpecific && elem.Tag == 3 {
				return append(append([]byte(nil), elem.FullBytes...), derWrap(0xa4, []byte{0x05, 0x00})...)
			}
			return elem.FullBytes
		})
		pastContainerDER := rewriteCertTBS(t, signLeafFromBox(t, b, nil), func(elem asn1.RawValue) []byte {
			if elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagSequence && len(elem.Bytes) > 0 && elem.Bytes[0] == 0x17 {
				return derWrap(0x30, []byte{0x17, 0x20})
			}
			return elem.FullBytes
		})
		extraCertDER := derWrap(0x30, append(append([]byte(nil), certDERBody(t, signLeafFromBox(t, b, nil))...), derWrap(0x05, nil)...))
		extraValidityDER := rewriteCertTBS(t, signLeafFromBox(t, b, nil), func(elem asn1.RawValue) []byte {
			if elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagSequence && len(elem.Bytes) > 0 && elem.Bytes[0] == 0x17 {
				body := append(append([]byte(nil), elem.Bytes...), derWrap(0x05, nil)...)
				return derWrap(0x30, body)
			}
			return elem.FullBytes
		})

		assertLeafInstallRefused(t, b, []derRefusal{
			{"non-DER-TRUE critical flag", badCritDER, "critical flag is not DER TRUE"},
			{"duplicate extension", dupExtDER, "duplicate extension"},
			{"KeyUsage unused bits set", unusedKUDER, "KeyUsage sets unused bits"},
			{"issuerUniqueID present", uniqDER, "issuer or subject unique IDs are not accepted"},
			{"subjectUniqueID alone", subjectUniqDER, "issuer or subject unique IDs are not accepted"},
			{"unknown TBSCertificate field", unknownFieldDER, "bad TBSCertificate field"},
			{"element runs past its container", pastContainerDER, "element runs past its container"},
			{"one extra top-level Certificate element", extraCertDER, "bad Certificate"},
			{"one extra Validity element", extraValidityDER, "bad Validity"},
			{"signatureAlgorithm mismatch", mismatchAlgDER, "signature algorithm mismatch"},
		})
	})
}

// TestUserIdentityRulePermissionsCleanupAndRedaction verifies key/backup
// directory and file permissions, staging cleanup on failure, retired CA
// integrity on replacement, read-only status ignoring the exclusive lock,
// omitting config digests from action logs, and dry-run plan modes.
func TestUserIdentityRulePermissionsCleanupAndRedaction(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	template := newRuleTemplateBox(t)

	t.Run("backup files are 0600, action logs omit config digests, and plan modes change nothing", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		mustRuleOK(t, os.RemoveAll(b.userCADir))
		before := b.snapshot()
		if planInit := b.mustOK(b.box("init-ca"), "init-ca plan"); planInit.result() != "planned" {
			t.Fatalf("init-ca plan: %s", planInit)
		}
		requireSameUserIdentitySnapshot(t, before, b.snapshot(), "init-ca without --apply")

		b2 := cloneUserIdentityBox(t, template)
		// ags.json holds the AGS signer key: a report names the configs it
		// wrote, and holds no digest of their old or new bytes, in any words.
		requireNoConfigDigest := func(mode string) {
			t.Helper()
			var digests []string
			addDigests := func() {
				for _, path := range []string{b2.agsConfig, b2.esConfig} {
					sum := sha256.Sum256(mustReadUserIdentityFile(t, path))
					digests = append(digests, hex.EncodeToString(sum[:4]))
				}
			}
			addDigests()
			run := b2.mustOK(b2.box(mode, "--name", "claude", "--apply"), mode)
			addDigests()
			if digests[0] == digests[2] || digests[1] == digests[3] {
				t.Fatalf("%s did not change both configs, so its report proves nothing", mode)
			}
			actions := fmt.Sprint(run.doc["actions"])
			for _, path := range []string{b2.agsConfig, b2.esConfig} {
				if !strings.Contains(actions, path) {
					t.Fatalf("%s did not report that it wrote %s\n%s", mode, path, run)
				}
			}
			for _, digest := range digests {
				if strings.Contains(strings.ToLower(run.stdout+run.stderr), digest) {
					t.Fatalf("%s report holds the config digest %s...\n%s", mode, digest, run)
				}
			}
		}
		requireNoConfigDigest("allow")
		backups, err := os.ReadDir(filepath.Join(b2.userCADir, "backups"))
		if err != nil || len(backups) == 0 {
			t.Fatalf("no backup created by allow: %v", err)
		}
		backupDir := filepath.Join(b2.userCADir, "backups", backups[0].Name())
		requireRuleMode(t, backupDir, 0o700)
		for _, name := range []string{"ags_config", "es_config", "ags_ca", "es_ca", "manifest.json"} {
			requireRuleMode(t, filepath.Join(backupDir, name), 0o600)
		}

		beforeRevoke := b2.snapshot()
		b2.clearSystemctlLog()
		if planRev := b2.mustOK(b2.box("revoke", "--name", "claude"), "revoke plan"); planRev.result() != "planned" {
			t.Fatalf("revoke plan: %s", planRev)
		}
		requireSameUserIdentitySnapshot(t, beforeRevoke, b2.snapshot(), "revoke without --apply")
		if len(b2.restarts()) != 0 {
			t.Fatalf("revoke without --apply restarted %v", b2.restarts())
		}
		requireNoConfigDigest("revoke")
	})

	t.Run("renewal pending/ and previous/ directories are 0700", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		b.mustOK(b.caller("request", "--name", "claude", "--renew"), "request --renew")
		pendingDir := filepath.Join(b.callerDir("claude"), "pending")
		requireRuleMode(t, pendingDir, 0o700)
		ca := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem")))
		caKey := userIdentityPrivateKey(t, filepath.Join(b.userCADir, "ca-key.pem"))
		pendingPub := userIdentityPrivateKey(t, filepath.Join(pendingDir, "key.pem")).Public()
		uri, _ := url.Parse("spiffe://execution.internal/user/claude")
		der := mustRuleCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(7777), Subject: pkix.Name{CommonName: "claude"},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(60 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true, URIs: []*url.URL{uri},
		}, ca, pendingPub, caKey)
		renewCert := filepath.Join(b.root, "renew.crt")
		writeRulePEM(t, renewCert, "CERTIFICATE", der)
		b.mustOK(b.caller("install", "--name", "claude", "--cert", renewCert), "install renewal")
		requireRuleMode(t, filepath.Join(b.callerDir("claude"), "previous"), 0o700)
	})

	t.Run("init-ca and request clean up staging and partial files when openssl fails", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		mustRuleOK(t, os.RemoveAll(b.userCADir))
		fakeBin := filepath.Join(b.root, "fail-req-openssl")
		script := "#!/usr/bin/python3\nimport os, sys\nif sys.argv[1] == 'genrsa':\n    out = sys.argv[sys.argv.index('-out')+1]\n    open(out, 'wb').write(b'dummy')\n    os.chmod(out, 0o600)\n    sys.exit(0)\nsys.stderr.write('simulated req failure\\n')\nsys.exit(1)\n"
		writeUserIdentityFile(t, fakeBin, []byte(script), 0o755)
		fields := b.layoutFields()
		fields["openssl_bin"] = fakeBin
		b.writeLayout(fields)

		if run := b.box("init-ca", "--apply"); run.code != 1 || run.result() != "failed" {
			t.Fatalf("init-ca with failing req: %s", run)
		}
		entries, err := os.ReadDir(b.etc)
		mustRuleOK(t, err)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "user-ca") {
				t.Fatalf("failed init-ca left %s behind in %s", e.Name(), b.etc)
			}
		}
		if reqRun := b.caller("request", "--name", "bob"); reqRun.code != 1 || reqRun.result() != "failed" {
			t.Fatalf("request with failing req: %s", reqRun)
		}
		for _, leftover := range []string{"key.pem", "request.csr", ".request.cnf"} {
			if _, err := os.Lstat(filepath.Join(b.callerDir("bob"), leftover)); !os.IsNotExist(err) {
				t.Fatalf("failed request left %s behind", leftover)
			}
		}
		before := userIdentityDirDigest(t, b.callerDir("claude"))
		if renewRun := b.caller("request", "--name", "claude", "--renew"); renewRun.code != 1 || renewRun.result() != "failed" {
			t.Fatalf("request --renew with failing req: %s", renewRun)
		}
		if _, err := os.Lstat(filepath.Join(b.callerDir("claude"), "pending")); !os.IsNotExist(err) {
			t.Fatalf("failed renewal left pending/ behind (%v), which refuses the next one", err)
		}
		requireSameUserIdentitySnapshot(t, before, userIdentityDirDigest(t, b.callerDir("claude")), "failed renewal")
	})

	t.Run("init-ca --replace fails when retired/<sha>.pem already exists with other bytes", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		b.mustOK(b.box("revoke", "--name", "claude", "--remove-ca", "--apply"), "revoke --remove-ca")
		kept := filepath.Join(b.userCADir, "retired", b.userCASHA256()+".pem")
		writeUserIdentityFile(t, kept, []byte("other bytes\n"), 0o644)
		run := b.box("init-ca", "--replace", "--apply")
		if run.code != 1 || run.result() != "failed" || !strings.Contains(run.message(), "exists and differs from the old CA certificate") {
			t.Fatalf("init-ca --replace with conflicting retired cert: %s", run)
		}
		if string(mustReadUserIdentityFile(t, kept)) != "other bytes\n" {
			t.Fatal("init-ca --replace overwrote conflicting retired cert")
		}
	})

	t.Run("read-only status runs even while another tool holds the lock", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		fd, err := syscall.Open(b.lock, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC, 0o600)
		mustRuleOK(t, err)
		t.Cleanup(func() { _ = syscall.Close(fd) })
		mustRuleOK(t, syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB))
		if st := b.box("status"); st.code != 0 || st.result() != "ok" {
			t.Fatalf("status while lock is held: want ok\n%s", st)
		}
	})

	t.Run("init-ca --replace removes its staging directory when openssl fails", func(t *testing.T) {
		t.Parallel()
		b := newUserIdentityBox(t)
		b.mustOK(b.box("init-ca", "--apply"), "init-ca")
		fakeBin := filepath.Join(b.root, "fail-replace-openssl")
		script := "#!/usr/bin/python3\n" +
			"import os, sys\n" +
			"if sys.argv[1] == 'genrsa':\n" +
			"    out = sys.argv[sys.argv.index('-out') + 1]\n" +
			"    open(out, 'wb').write(b'dummy')\n" +
			"    os.chmod(out, 0o600)\n" +
			"    sys.exit(0)\n" +
			"sys.stderr.write('simulated replace failure\\n')\n" +
			"sys.exit(1)\n"
		writeUserIdentityFile(t, fakeBin, []byte(script), 0o755)
		fields := b.layoutFields()
		fields["openssl_bin"] = fakeBin
		b.writeLayout(fields)
		before := b.snapshot()
		run := b.box("init-ca", "--replace", "--apply")
		t.Logf("failed init-ca --replace: exit=%d result=%q message=%q", run.code, run.result(), run.message())
		if run.code != 1 || run.result() != "failed" || !strings.Contains(run.message(), "simulated replace failure") {
			t.Fatalf("init-ca --replace with failing openssl: %s", run)
		}
		entries, err := os.ReadDir(b.userCADir)
		mustRuleOK(t, err)
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), "next") {
				t.Fatalf("failed init-ca --replace left %s behind", entry.Name())
			}
		}
		requireSameUserIdentitySnapshot(t, before, b.snapshot(), "failed init-ca --replace")
	})

	t.Run("request removes a partial request.csr when openssl fails", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		fakeBin := filepath.Join(b.root, "partial-csr-openssl")
		script := "#!/usr/bin/python3\n" +
			"import os, sys\n" +
			"if sys.argv[1] == 'genrsa':\n" +
			"    out = sys.argv[sys.argv.index('-out') + 1]\n" +
			"    open(out, 'wb').write(b'dummy')\n" +
			"    os.chmod(out, 0o600)\n" +
			"    sys.exit(0)\n" +
			"out = sys.argv[sys.argv.index('-out') + 1]\n" +
			"open(out, 'wb').write(b'partial csr\\n')\n" +
			"sys.stderr.write('simulated partial csr failure\\n')\n" +
			"sys.exit(1)\n"
		writeUserIdentityFile(t, fakeBin, []byte(script), 0o755)
		fields := b.layoutFields()
		fields["openssl_bin"] = fakeBin
		b.writeLayout(fields)
		run := b.caller("request", "--name", "bob")
		t.Logf("partial request failure: exit=%d result=%q message=%q", run.code, run.result(), run.message())
		if run.code != 1 || run.result() != "failed" || !strings.Contains(run.message(), "simulated partial csr failure") {
			t.Fatalf("request with partial CSR failure: %s", run)
		}
		for _, leftover := range []string{"key.pem", "request.csr", ".request.cnf"} {
			if _, err := os.Lstat(filepath.Join(b.callerDir("bob"), leftover)); !os.IsNotExist(err) {
				t.Fatalf("failed request left %s behind: %v", leftover, err)
			}
		}
	})

	t.Run("replaced CA keeps an earlier retirement time", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		b.mustOK(b.box("revoke", "--name", "claude", "--remove-ca", "--apply"), "revoke --remove-ca")
		const retiredAt = "2020-01-01T00:00:00Z"
		editUserIdentityFile(t, b.registryPath(), func(s string) string {
			var registry map[string]any
			mustRuleOK(t, json.Unmarshal([]byte(s), &registry))
			registry["ca"].(map[string]any)["retired_at"] = retiredAt
			out, err := json.MarshalIndent(registry, "", "  ")
			mustRuleOK(t, err)
			return string(out) + "\n"
		})
		b.mustOK(b.box("init-ca", "--replace", "--apply"), "init-ca --replace")
		registry := ruleReadRegistry(t, b)
		if len(registry.RetiredCAs) != 1 {
			t.Fatalf("replacement recorded %d retired CAs, want 1", len(registry.RetiredCAs))
		}
		entry := registry.RetiredCAs[0]
		if entry["retired_at"] != retiredAt {
			t.Fatalf("retired CA retired_at = %v, want preserved %s", entry["retired_at"], retiredAt)
		}
		if entry["replaced_at"] == nil || entry["replaced_at"] == retiredAt {
			t.Fatalf("retired CA replaced_at = %v, want the replacement time", entry["replaced_at"])
		}
	})

	t.Run("replaced CA marks a CA not previously retired as retired now", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		b.mustOK(b.box("revoke", "--name", "claude", "--apply"), "revoke claude")
		b.mustOK(b.box("init-ca", "--replace", "--apply"), "init-ca --replace")
		registry := ruleReadRegistry(t, b)
		if len(registry.RetiredCAs) != 1 {
			t.Fatalf("replacement recorded %d retired CAs, want 1", len(registry.RetiredCAs))
		}
		entry := registry.RetiredCAs[0]
		retiredAt, retiredOK := entry["retired_at"].(string)
		replacedAt, replacedOK := entry["replaced_at"].(string)
		if !retiredOK || retiredAt == "" || !replacedOK || retiredAt != replacedAt {
			t.Fatalf("retired_at = %v, replaced_at = %v, want equal non-empty times", entry["retired_at"], entry["replaced_at"])
		}
	})

	t.Run("init-ca --replace without --apply leaves a staged replacement untouched", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		b.mustOK(b.box("revoke", "--name", "claude", "--apply"), "revoke claude")
		next := filepath.Join(b.userCADir, "next")
		mustRuleOK(t, os.Mkdir(next, 0o700))
		writeUserIdentityFile(t, filepath.Join(next, "ca-cert.pem"), []byte("dummy"), 0o644)
		before := b.snapshot()
		plan := b.mustOK(b.box("init-ca", "--replace"), "init-ca --replace plan over staged next")
		if plan.result() != "planned" {
			t.Fatalf("init-ca --replace plan over staged next: %s", plan)
		}
		requireSameUserIdentitySnapshot(t, before, b.snapshot(), "planned init-ca --replace over staged next")
		if _, err := os.Lstat(next); err != nil {
			t.Fatalf("planned init-ca --replace removed next/: %v", err)
		}
	})

	t.Run("init-ca --replace without --apply leaves a committed replacement untouched", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		b.mustOK(b.box("revoke", "--name", "claude", "--apply"), "revoke claude")
		run := b.boxWithFault("finish-replacement-fails", "init-ca", "--replace", "--apply")
		if run.code != 1 || run.result() != "failed" || !strings.Contains(run.message(), "run init-ca --replace --apply again to finish") {
			t.Fatalf("init-ca --replace whose move failed: %s", run)
		}
		next := filepath.Join(b.userCADir, "next")
		if _, err := os.Lstat(next); err != nil {
			t.Fatalf("failed move left no next/: %v", err)
		}
		before := b.snapshot()
		plan := b.mustOK(b.box("init-ca", "--replace"), "init-ca --replace plan over committed next")
		if plan.result() != "planned" {
			t.Fatalf("init-ca --replace plan over committed next: %s", plan)
		}
		requireSameUserIdentitySnapshot(t, before, b.snapshot(), "planned finish of committed replacement")
		if _, err := os.Lstat(next); err != nil {
			t.Fatalf("planned finish removed next/: %v", err)
		}
	})
}

// TestUserIdentityRuleStatusCheckAndLimits verifies status drift and expiry
// attention thresholds (14-day leaf / 30-day CA), install's 300-second clock
// skew tolerance, and caller check's expiry and pending-renewal diagnostics.
func TestUserIdentityRuleStatusCheckAndLimits(t *testing.T) {
	t.Parallel()
	requireUserIdentityOpenSSL3(t)
	template := newRuleTemplateBox(t)

	t.Run("status flags single-service allowlist, missing CA, mismatched CA files, shared CA ref, and dead unit", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		addClaude := func(path string) {
			handEditUserIdentityConfig(t, path, func(doc map[string]any) {
				authz := doc["authorization"].(map[string]any)
				authz["allowed_spiffe_path_prefixes"] = append(authz["allowed_spiffe_path_prefixes"].([]any), "user/claude")
			})
		}
		esOnly := cloneUserIdentityBox(t, template)
		addClaude(esOnly.esConfig)
		if st := esOnly.box("status"); st.code != 1 || st.result() != "attention" || !strings.Contains(st.stdout, "only in ES") {
			t.Fatalf("status with user/claude in ES only:\n%s", st)
		}
		addClaude(b.agsConfig)
		if st := b.box("status"); st.code != 1 || st.result() != "attention" || !strings.Contains(st.stdout, "only in AGS") {
			t.Fatalf("status with user/claude in AGS only:\n%s", st)
		}
		addClaude(b.esConfig)
		if st := b.box("status"); st.code != 1 || st.result() != "attention" || !strings.Contains(st.stdout, "user CA is not installed in both client CA files") {
			t.Fatalf("status with allowed user and absent CA:\n%s", st)
		}
		userCA := mustReadUserIdentityFile(t, filepath.Join(b.userCADir, "ca-cert.pem"))
		writeUserIdentityFile(t, b.esCA, append(append([]byte(nil), b.extCAPEM...), userCA...), 0o640)
		if st := b.box("status"); st.code != 1 || !strings.Contains(st.stdout, "user CA is not installed in both client CA files") {
			t.Fatalf("status with allowed user and the CA at ES only:\n%s", st)
		}
		_, _, extraCA := userIdentityTestCA(t, "Extra Anchor")
		writeUserIdentityFile(t, b.esCA, append(append([]byte(nil), b.extCAPEM...), extraCA...), 0o640)
		editUserIdentityFile(t, b.arsConfig, func(s string) string { return mustReplaceOnce(t, s, "/abs/path/tls/runtime-ca.pem", b.agsCA) })
		editUserIdentityFile(t, b.agsConfig, func(s string) string { return mustReplaceOnce(t, s, b.agsCA, b.agsCA+".other") })
		for _, unit := range []string{"ags.service", "es.service"} {
			writeUserIdentityFile(t, filepath.Join(b.units, unit+".pid"), []byte("0"), 0o644)
		}
		st := b.box("status")
		if st.code != 1 || st.result() != "attention" {
			t.Fatalf("status with drifted files and stopped unit:\n%s", st)
		}
		checkState := map[string]string{}
		for _, raw := range st.doc["checks"].([]any) {
			c := raw.(map[string]any)
			checkState[c["name"].(string)] = c["state"].(string)
		}
		for _, name := range []string{"client CA files identical", "client CA files read elsewhere", "AGS client CA path", "ags.service", "es.service"} {
			if checkState[name] != "attention" {
				t.Fatalf("status check %q state = %q, want attention\n%s", name, checkState[name], st)
			}
		}
	})

	t.Run("status enforces default 14-day cert and 30-day CA attention thresholds", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		setLeafDays := func(days float64) {
			editUserIdentityFile(t, b.registryPath(), func(s string) string {
				var reg map[string]any
				mustRuleOK(t, json.Unmarshal([]byte(s), &reg))
				certs := reg["names"].(map[string]any)["claude"].(map[string]any)["certificates"].([]any)
				certs[0].(map[string]any)["not_after_epoch"] = int64(time.Now().Add(time.Duration(days * float64(24*time.Hour))).Unix())
				out, _ := json.MarshalIndent(reg, "", "  ")
				return string(out) + "\n"
			})
		}
		setLeafDays(14.5)
		if st := b.box("status"); st.code != 0 || st.result() != "ok" {
			t.Fatalf("status with 14 full days left on leaf: want ok\n%s", st)
		}
		setLeafDays(13.5)
		if st := b.box("status"); st.code != 1 || st.result() != "attention" {
			t.Fatalf("status with 13 full days left on leaf: want attention\n%s", st)
		}
		setLeafDays(-1)
		if st := b.box("status"); st.code != 1 || !strings.Contains(st.stdout, "every certificate has expired") {
			t.Fatalf("status with an expired leaf of an active name: want attention\n%s", st)
		}
		setLeafDays(60)
		certPath := filepath.Join(b.userCADir, "ca-cert.pem")
		old := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, certPath))
		caKey := userIdentityPrivateKey(t, filepath.Join(b.userCADir, "ca-key.pem"))
		setCADays := func(days float64) {
			tmpl := validCATemplate(old)
			tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Duration(days*float64(24*time.Hour)))
			der := mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey)
			writeRulePEM(t, certPath, "CERTIFICATE", der)
			updateRegistryForCACert(t, b, der, nil)
		}
		setCADays(30.5)
		if st := b.box("status"); st.code != 0 || st.result() != "ok" {
			t.Fatalf("status with 30 full days left on CA: want ok\n%s", st)
		}
		setCADays(29.5)
		if st := b.box("status"); st.code != 1 || st.result() != "attention" {
			t.Fatalf("status with 29 full days left on CA: want attention\n%s", st)
		}
	})

	t.Run("install tolerates 300s clock skew and check flags expiring, expired, and pending renewal", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		skewDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(120*time.Second), time.Now().Add(60*24*time.Hour)
		})
		skewPath := filepath.Join(b.root, "skew.crt")
		writeRulePEM(t, skewPath, "CERTIFICATE", skewDER)
		b.mustOK(b.caller("install", "--name", "claude", "--cert", skewPath), "install within 300s clock skew")

		soonDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(10*24*time.Hour)
		})
		writeRulePEM(t, filepath.Join(b.callerDir("claude"), "cert.pem"), "CERTIFICATE", soonDER)
		if soon := b.caller("check", "--name", "claude"); soon.code != 1 || soon.result() != "attention" {
			t.Fatalf("check with 10 days left: want attention\n%s", soon)
		}
		expDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour)
		})
		writeRulePEM(t, filepath.Join(b.callerDir("claude"), "cert.pem"), "CERTIFICATE", expDER)
		exp := b.caller("check", "--name", "claude")
		foundFail := false
		for _, raw := range exp.doc["checks"].([]any) {
			c := raw.(map[string]any)
			foundFail = foundFail || (c["name"] == "certificate" && c["state"] == "fail")
		}
		if exp.code != 1 || exp.result() != "attention" || !foundFail {
			t.Fatalf("check with expired cert: want exit 1 attention with certificate fail\n%s", exp)
		}
		b.mustOK(b.caller("install", "--name", "claude", "--cert", skewPath), "reinstall healthy cert")
		mustRuleOK(t, os.Mkdir(filepath.Join(b.callerDir("claude"), "pending"), 0o700))
		if pend := b.caller("check", "--name", "claude"); pend.code != 1 || pend.result() != "attention" || !strings.Contains(pend.stdout, "renewal key is pending") {
			t.Fatalf("check with pending/: want attention naming pending renewal\n%s", pend)
		}
	})

	t.Run("issue accepts a CSR file of exactly 16384 bytes", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		der := mustRuleCSR(t, mustRuleECKey(t), "bob")
		block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
		if len(block) >= 16*1024 {
			t.Fatalf("the test CSR is %d bytes, want under 16384", len(block))
		}
		csrPath := filepath.Join(b.root, "exact-limit.csr")
		writeUserIdentityFile(t, csrPath, append(block, bytes.Repeat([]byte(" "), 16*1024-len(block))...), 0o644)
		out := filepath.Join(b.root, "exact-limit.crt")
		run := b.box("issue", "--name", "bob", "--csr", csrPath, "--out", out, "--apply")
		if run.code != 0 || run.result() != "ok" {
			t.Fatalf("issue with a 16384-byte CSR: %s", run)
		}
		if _, err := os.Lstat(out); err != nil {
			t.Fatalf("issue did not write %s: %v", out, err)
		}
	})

	t.Run("issue checks the CA validity threshold", func(t *testing.T) {
		t.Parallel()
		setIssueCADays := func(t *testing.T, b *userIdentityBox, days float64) {
			t.Helper()
			certPath := filepath.Join(b.userCADir, "ca-cert.pem")
			old := parseUserIdentityPEMCert(t, mustReadUserIdentityFile(t, certPath))
			caKey := userIdentityPrivateKey(t, filepath.Join(b.userCADir, "ca-key.pem"))
			tmpl := validCATemplate(old)
			tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Duration(days*float64(24*time.Hour)))
			der := mustRuleCert(t, tmpl, tmpl, &caKey.PublicKey, caKey)
			writeRulePEM(t, certPath, "CERTIFICATE", der)
			updateRegistryForCACert(t, b, der, nil)
		}
		refuseBox := cloneUserIdentityBox(t, template)
		setIssueCADays(t, refuseBox, 90.5)
		refuseCSR := filepath.Join(refuseBox.root, "ca-threshold.csr")
		writeRulePEM(t, refuseCSR, "CERTIFICATE REQUEST", mustRuleCSR(t, mustRuleECKey(t), "bob"))
		before := refuseBox.snapshot()
		run := refuseBox.box("issue", "--name", "bob", "--csr", refuseCSR, "--out", filepath.Join(refuseBox.root, "ca-threshold.crt"), "--apply")
		t.Logf("issue under CA with 90.5 days: exit=%d result=%q message=%q", run.code, run.result(), run.message())
		if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), "before a 90-day certificate would") {
			t.Fatalf("issue under CA with 90.5 days left: %s", run)
		}
		requireSameUserIdentitySnapshot(t, before, refuseBox.snapshot(), "issue refused for CA validity")

		acceptBox := cloneUserIdentityBox(t, template)
		setIssueCADays(t, acceptBox, 91.5)
		acceptCSR := filepath.Join(acceptBox.root, "ca-threshold.csr")
		writeRulePEM(t, acceptCSR, "CERTIFICATE REQUEST", mustRuleCSR(t, mustRuleECKey(t), "bob"))
		out := filepath.Join(acceptBox.root, "ca-threshold.crt")
		accept := acceptBox.box("issue", "--name", "bob", "--csr", acceptCSR, "--out", out, "--apply")
		if accept.code != 0 || accept.result() != "ok" {
			t.Fatalf("issue under CA with 91.5 days left: %s", accept)
		}
		if _, err := os.Lstat(out); err != nil {
			t.Fatalf("issue under CA with 91.5 days left did not write %s: %v", out, err)
		}
	})

	t.Run("install enforces the 300-second clock skew boundary", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		withinDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(200*time.Second), time.Now().Add(60*24*time.Hour)
		})
		withinPath := filepath.Join(b.root, "skew-within.crt")
		writeRulePEM(t, withinPath, "CERTIFICATE", withinDER)
		b.mustOK(b.caller("install", "--name", "claude", "--cert", withinPath), "install with 200s future notBefore")
		beyondDER := signLeafFromBox(t, b, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(400*time.Second), time.Now().Add(60*24*time.Hour)
		})
		beyondPath := filepath.Join(b.root, "skew-beyond.crt")
		writeRulePEM(t, beyondPath, "CERTIFICATE", beyondDER)
		before := userIdentityDirDigest(t, b.callerDir("claude"))
		run := b.caller("install", "--name", "claude", "--cert", beyondPath)
		t.Logf("skew refusal: exit=%d result=%q message=%q", run.code, run.result(), run.message())
		if run.code != 1 || run.result() != "refused" || !strings.Contains(run.message(), "not valid now") {
			t.Fatalf("install with 400s future notBefore: %s", run)
		}
		requireSameUserIdentitySnapshot(t, before, userIdentityDirDigest(t, b.callerDir("claude")), "refused clock skew install")
	})

	t.Run("check enforces the certificate attention threshold", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		setDaysLeft := func(days float64) {
			der := signLeafFromBox(t, b, func(c *x509.Certificate) {
				c.NotBefore, c.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Duration(days*float64(24*time.Hour)))
			})
			writeRulePEM(t, filepath.Join(b.callerDir("claude"), "cert.pem"), "CERTIFICATE", der)
		}
		setDaysLeft(20)
		if run := b.caller("check", "--name", "claude"); run.code != 0 || run.result() != "ok" {
			t.Fatalf("check with 20 days left: want ok\n%s", run)
		}
		setDaysLeft(14.5)
		if run := b.caller("check", "--name", "claude"); run.code != 0 || run.result() != "ok" {
			t.Fatalf("check with 14.5 days left: want ok\n%s", run)
		}
		setDaysLeft(13.5)
		if run := b.caller("check", "--name", "claude"); run.code != 1 || run.result() != "attention" {
			t.Fatalf("check with 13.5 days left: want attention\n%s", run)
		}
	})

	t.Run("status reports a command that exists but cannot be started", func(t *testing.T) {
		t.Parallel()
		b := cloneUserIdentityBox(t, template)
		fields := b.layoutFields()
		fields["systemctl_bin"] = b.units
		b.writeLayout(fields)
		before := b.snapshot()
		run := b.box("status")
		t.Logf("status with an unstartable systemctl: exit=%d result=%q message=%q", run.code, run.result(), run.message())
		if run.code != 1 || run.result() != "attention" || strings.Contains(run.stderr, "Traceback") {
			t.Fatalf("status with an unstartable systemctl: %s", run)
		}
		found := false
		for _, raw := range run.doc["checks"].([]any) {
			check, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("status check is not an object: %v", raw)
			}
			name, _ := check["name"].(string)
			state, _ := check["state"].(string)
			detail, _ := check["detail"].(string)
			if name == "ags.service" && state == "attention" && strings.Contains(detail, "cannot run "+b.units+":") {
				found = true
			}
		}
		if !found {
			t.Fatalf("status did not report the unstartable command for ags.service:\n%s", run)
		}
		requireSameUserIdentitySnapshot(t, before, b.snapshot(), "status with an unstartable command")
	})
}
