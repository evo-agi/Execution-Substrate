package scripts_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The setup leaves the mode of its TLS keys to openssl: the key has mode 0600
// under a umask that takes nothing away, and nothing changes the mode, so it
// had that mode from the start.
func TestSupportedLocalLeafKeysAreMadePrivate(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	s := newSigningKeyRenderSetup(t)
	bin := t.TempDir()
	writeExecutable(t, bin, "chmod", "#!/bin/sh\necho \"chmod $*\" >&2\nexit 1\n")
	output, err := s.bash(`umask 000
P="$SUPPORTED_LOCAL_PROOF_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$P/tls/ca-key.pem" -out "$P/tls/ca.pem" -subj /CN=test -days 1 >/dev/null 2>&1
make_leaf_certificate "$P/tls" "$P/tls/ca.pem" "$P/tls/ca-key.pem" leaf client.test DNS:client.test`,
		"PATH="+bin+":"+os.Getenv("PATH"))
	if err != nil || strings.Contains(output, "chmod") {
		t.Fatalf("%v, want success without a chmod\n%s", err, output)
	}
	got := rootPathStat(t, filepath.Join(s.proof, "tls", "leaf-key.pem"))
	if got.mode != 0o600 || !strings.Contains(got.bytes, "PRIVATE KEY") {
		t.Errorf("leaf-key.pem has mode %04o and %d bytes, want a private key with mode 0600", got.mode, len(got.bytes))
	}
}
