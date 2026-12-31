package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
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

// TestPrintsTheNamesInAServersCertificateOnItsOwnLine: Go's error for a
// certificate of another name lists the names in it, before anything shows
// who made that certificate.
func TestPrintsTheNamesInAServersCertificateOnItsOwnLine(t *testing.T) {
	f := newFixture(t)
	f.revoke(carriedOverRevocations...)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{foreignText}}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f.pki.egsCertPath, f.pki.egsKeyPath = filepath.Join(f.dir, "own-cert.pem"), filepath.Join(f.dir, "own-key.pem")
	writeFile(t, f.pki.egsCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}))
	writeFile(t, f.pki.egsKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	f.serveAsEGS(func(http.ResponseWriter, *http.Request) {
		t.Error("the command sent its request to a server it cannot verify")
	})

	code, out, errOut := f.run()
	if code != 2 || out != "" {
		t.Errorf("exit %d, stdout %q, want 2 and nothing", code, out)
	}
	requirePrintable(t, errOut, 1)
	if !strings.HasPrefix(errOut, "revocationcarryover: ask EGS for its list: ") || !strings.Contains(errOut, foreignTextPrinted) {
		t.Errorf("stderr %q, want the error of the request with the name %q", errOut, foreignTextPrinted)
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

// TestPrintsOneLineForEachEntryOfTheReport gives every text in the report the
// same treatment, also in a field that is added later.
func TestPrintsOneLineForEachEntryOfTheReport(t *testing.T) {
	var r report
	lines := 2 // the counts and the verdict
	fields := reflect.ValueOf(&r).Elem()
	for i := range fields.NumField() {
		// The fields are not exported: reach each one through its address.
		field := reflect.NewAt(fields.Field(i).Type(), fields.Field(i).Addr().UnsafePointer()).Elem()
		switch list := field.Addr().Interface().(type) {
		case *[]string:
			*list = []string{foreignText}
			lines++
		case *[]carried:
			*list = []carried{{from: foreignText, to: foreignText, publisher: foreignText, registry: foreignText}}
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
