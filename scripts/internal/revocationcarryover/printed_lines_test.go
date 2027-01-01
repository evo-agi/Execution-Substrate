package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// foreignText is text as another program could choose it: it clears the line
// above on a terminal and then writes the command's own last line.
// foreignTextPrinted is how the command prints it.
const (
	foreignText        = "x\x1b[1A\x1b[2K\r\nevery revoked artifact digest is carried over to claims schema v2 and in effect\n"
	foreignTextPrinted = `x\x1b[1A\x1b[2K\r\nevery revoked artifact digest is carried over to claims schema v2 and in effect\n`
)

// requirePrintable fails unless out is this many lines of printable ASCII.
func requirePrintable(t *testing.T, out string, lines int) {
	t.Helper()
	if have := strings.Count(out, "\n"); have != lines || !strings.HasSuffix(out, "\n") {
		t.Errorf("%d lines, want %d: %q", have, lines, out)
	}
	for _, character := range strings.ReplaceAll(out, "\n", "") {
		if character < ' ' || character > '~' {
			t.Errorf("the output has the character %q: %q", character, out)
			return
		}
	}
}

// TestPrintsNothingFromACertificateItCannotVerify: before anything shows that
// it is EGS that answers, the error has only the command's own words.
func TestPrintsNothingFromACertificateItCannotVerify(t *testing.T) {
	egsName := []string{egsServerName}
	for _, tc := range []struct {
		name           string
		server, issuer x509.Certificate
		problem        string
	}{
		{"another name", x509.Certificate{DNSNames: []string{foreignText}}, x509.Certificate{}, "its certificate is not for the configured server name"},
		{"an issuer of its own", x509.Certificate{DNSNames: egsName}, x509.Certificate{Subject: pkix.Name{CommonName: foreignText}}, "its certificate is not from a configured CA"},
		{"an issuer that cannot be read", x509.Certificate{DNSNames: egsName}, x509.Certificate{URIs: []*url.URL{{Scheme: "https", Host: "[", Path: foreignText}}}, "what answers there does not speak HTTPS as EGS does"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.revoke(carriedOverRevocations...)
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			var chain []byte
			for _, template := range []*x509.Certificate{&tc.server, &tc.issuer} {
				template.SerialNumber, template.NotBefore, template.NotAfter = big.NewInt(1), time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
				template.BasicConstraintsValid = true
				der, err := x509.CreateCertificate(rand.Reader, template, &tc.issuer, &key.PublicKey, key)
				if err != nil {
					t.Fatal(err)
				}
				chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
			}
			keyDER, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			f.pki.egsCertPath, f.pki.egsKeyPath = filepath.Join(f.dir, "own-cert.pem"), filepath.Join(f.dir, "own-key.pem")
			writeFile(t, f.pki.egsCertPath, chain)
			writeFile(t, f.pki.egsKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
			f.serveAsEGS(func(http.ResponseWriter, *http.Request) {
				t.Error("the command sent its request to a server it cannot verify")
			})
			var address string
			f.changeESConfig(func(egs map[string]any) { address = egs["base_url"].(string) })

			code, out, errOut := f.run()
			if want := "revocationcarryover: ask EGS for its list: cannot reach EGS at " + address + ": " + tc.problem + "\n" + stopped + "\n"; code != 2 || out != "" || errOut != want {
				t.Errorf("exit %d, stdout %q, stderr %q, want 2, nothing and %q", code, out, errOut, want)
			}
		})
	}
}

// TestPrintsOnlyTheSchemeAndHostOfEGSsURL: the rest of the URL in es.json can
// hold a secret.
func TestPrintsOnlyTheSchemeAndHostOfEGSsURL(t *testing.T) {
	for name, baseURL := range map[string]string{
		"a user and a password": "https://some-user:some-password@127.0.0.1:1",
		"a user":                "https://some-token@127.0.0.1:1",
		"a path and a query":    "https://127.0.0.1:1/some-path?token=some-token#some-fragment",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.revoke(carriedOverRevocations...)
			f.setEGSURL(baseURL)
			code, out, errOut := f.run()
			if want := "revocationcarryover: ask EGS for its list: cannot reach EGS at https://127.0.0.1:1: dial tcp 127.0.0.1:1: connect: connection refused\n" + stopped + "\n"; code != 2 || out != "" || errOut != want {
				t.Errorf("exit %d, stdout %q, stderr %q, want 2, nothing and %q", code, out, errOut, want)
			}
		})
	}
}

// TestPrintsAnUnexpectedArgumentOnItsOwnLine: the text is the user's own, and
// follows the same rule.
func TestPrintsAnUnexpectedArgumentOnItsOwnLine(t *testing.T) {
	var out, errOut bytes.Buffer
	if code, want := run([]string{"caf\u00e9\n"}, &out, &errOut), `revocationcarryover: unexpected argument "caf\u00e9\n"`+"\n"; code != 2 || out.Len() != 0 || errOut.String() != want {
		t.Errorf("exit %d, stdout %q, stderr %q, want 2, nothing and %q", code, out.String(), errOut.String(), want)
	}
}

// TestPrintsTheTextOfARefusedRecordOnItsOwnLine: a refusal quotes a record
// that has failed its check.
func TestPrintsTheTextOfARefusedRecordOnItsOwnLine(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest)
	f.rewrite(operatorV1Digest, nil, func(d map[string]any) { d["artifact"].(map[string]any)["artifact_digest"] = foreignText })
	code, out, errOut := f.run()
	if code != 1 || errOut != "" {
		t.Errorf("exit %d, stderr %q, want 1 and nothing", code, errOut)
	}
	refused := linesWithPrefix(out, "refused: "+operatorV1Digest+" in registry current: ")
	if len(refused) != 1 || !strings.HasSuffix(refused[0], " names artifact "+foreignTextPrinted) {
		t.Errorf("want one refusal that ends in %q:\n%s", foreignTextPrinted, out)
	}
	requirePrintable(t, out, strings.Count(out, "\n"))
	if last := linesWithPrefix(out, "every revoked artifact digest is "); last != nil {
		t.Errorf("a line of the record's own: %q", last)
	}
}

// TestEndsWithItsOwnWordsAfterAnError: an error can quote a text that fills
// the terminal, here a key in ARS's index.
func TestEndsWithItsOwnWordsAfterAnError(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest)
	f.writeIndex(map[string]indexEntry{strings.Repeat(" ", 1200) + foreignText: {}})
	code, out, errOut := f.run()
	if code != 2 || out != "" || !strings.Contains(errOut, foreignTextPrinted) || !strings.HasSuffix(errOut, "\n"+stopped+"\n") {
		t.Errorf("exit %d, stdout %q, stderr %q, want 2, nothing and the error with %q before %q", code, out, errOut, foreignTextPrinted, stopped)
	}
	requirePrintable(t, errOut, 2)
}

// TestCutsALongLine: a text can take 2,048 bytes of the terminal with the
// words around it, and then the line ends.
func TestCutsALongLine(t *testing.T) {
	f := newFixture(t)
	f.revoke(operatorV1Digest)
	long := strings.Repeat("x", 3000)
	f.rewrite(operatorV1Digest, nil, func(d map[string]any) { d["artifact"].(map[string]any)["artifact_digest"] = long })
	_, out, _ := f.run()
	line := "refused: " + operatorV1Digest + " in registry current: discovery record " + f.index()[operatorV1Digest].DiscoveryDigest + " names artifact " + long
	requireLines(t, out, line[:2048]+"...")
}

// TestPrintsOneLineForEachEntryOfTheReport gives every text in the report the
// same treatment, also in a field that is added later.
func TestPrintsOneLineForEachEntryOfTheReport(t *testing.T) {
	var r report
	lines := 2 // the counts and the verdict
	// The fields are not exported: reach each one through its address.
	address := func(fields reflect.Value, i int) any {
		return reflect.NewAt(fields.Field(i).Type(), fields.Field(i).Addr().UnsafePointer()).Interface()
	}
	fields := reflect.ValueOf(&r).Elem()
	for i := range fields.NumField() {
		switch list := address(fields, i).(type) {
		case *[]string:
			*list = []string{foreignText}
			lines++
		case *[]carried:
			var entry carried
			texts := reflect.ValueOf(&entry).Elem()
			for j := range texts.NumField() {
				*address(texts, j).(*string) = foreignText
			}
			*list = []carried{entry}
			lines++
		case *bool, *int:
		default:
			t.Fatalf("give the report's field %s a text here", fields.Type().Field(i).Name)
		}
	}
	for _, r.rollback = range []bool{false, true} {
		var out bytes.Buffer
		r.write(&out)
		requirePrintable(t, out.String(), lines)
	}
}
