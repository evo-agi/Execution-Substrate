package app_test

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agsconfig "execution-substrate/ags/config"
)

// ownWords is what a run of AGS wrote to stderr itself, without the log lines
// about its requests to the store, which have times.
func ownWords(stderr string) string {
	var own strings.Builder
	for line := range strings.Lines(stderr) {
		if !strings.Contains(line, `"event":"outbound_dependency_complete"`) {
			own.WriteString(line)
		}
	}
	return own.String()
}

// TestAGSDiagnoseSaysWhatAStartSays: `ags diagnose` refuses what a start refuses,
// with the same words, and takes what a start takes.
func TestAGSDiagnoseSaysWhatAStartSays(t *testing.T) {
	t.Parallel()
	bin := StartRulesBuildBinary(t, "execution-substrate/cmd/ags")
	fixture := newTLSFixture(t)
	file := func(t *testing.T, content string) string {
		path := filepath.Join(t.TempDir(), "file")
		StartRulesWriteFile(t, path, []byte(content))
		return path
	}

	for name, row := range map[string]struct {
		change func(t *testing.T, cfg *agsconfig.Config)
		want   string
	}{
		"a missing server certificate": {func(t *testing.T, cfg *agsconfig.Config) {
			cfg.TLS.CertFile = filepath.Join(t.TempDir(), "missing.pem")
		}, "build app: "},
		"a login key that others can read": {func(t *testing.T, cfg *agsconfig.Config) {
			key, err := os.ReadFile(cfg.SecretStore.ClientKeyFile)
			if err != nil {
				t.Fatal(err)
			}
			cfg.SecretStore.ClientKeyFile = file(t, string(key))
			if err := os.Chmod(cfg.SecretStore.ClientKeyFile, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "build app: secret_store.client_key_file "},
		"a server certificate that is none": {func(t *testing.T, cfg *agsconfig.Config) {
			cfg.TLS.CertFile = file(t, "not a certificate\n")
		}, "start app: load tls key pair: "},
		"a client CA that is none": {func(t *testing.T, cfg *agsconfig.Config) {
			cfg.TLS.ClientCAFile = file(t, "not a certificate\n")
		}, "start app: append client ca file: "},
		"a public key of another key": {func(_ *testing.T, cfg *agsconfig.Config) {
			cfg.Signer.PublicKeyHex = fixture.egsPublicKeyHex
		}, "start app: check the signing key: "},
		"a key that the store does not have": {func(_ *testing.T, cfg *agsconfig.Config) {
			cfg.Signer.KeyName = "ags-signing-9"
		}, "start app: check the signing key: "},
		"a store that is away": {func(t *testing.T, cfg *agsconfig.Config) {
			store := newTLSFixture(t).agsStore
			store.Memory.SetAvailable(false)
			cfg.SecretStore = store.Config()
		}, "start app: check the signing key: secret store unavailable: "},
		"an address that the host does not have": {func(_ *testing.T, cfg *agsconfig.Config) {
			cfg.HTTP.BindAddress = "203.0.113.7"
		}, "start app: listen: listen tcp 203.0.113.7:"},
		"an address with a port behind it": {func(_ *testing.T, cfg *agsconfig.Config) {
			cfg.HTTP.BindAddress = "127.0.0.1:8443"
		}, "start app: listen: listen tcp: lookup 127.0.0.1:8443: "},
		"an address that is none": {func(_ *testing.T, cfg *agsconfig.Config) {
			cfg.HTTP.BindAddress = "not an address"
		}, "start app: listen: listen tcp: lookup not an address: "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := StartRulesAGSConfig(fixture)
			row.change(t, &cfg)
			path := StartRulesWriteConfig(t, cfg)
			stdout, stderr, code := StartRulesRunCommand(t, bin, "-config", path)
			started := ownWords(stderr)
			if code != 1 || stdout != "" || !strings.HasPrefix(started, row.want) {
				t.Fatalf("a start: exit %d stdout %q stderr %q, want exit 1 and %q", code, stdout, started, row.want)
			}
			// What they say about the address names the port that each tried.
			started = strings.Replace(started, fmt.Sprintf("listen tcp %s:%d: ", cfg.HTTP.BindAddress, cfg.HTTP.Port), "listen tcp "+cfg.HTTP.BindAddress+":0: ", 1)
			stdout, stderr, code = StartRulesRunCommand(t, bin, "diagnose", "-config", path)
			if diagnosed := ownWords(stderr); code != 1 || stdout != "" || diagnosed != started {
				t.Fatalf("diagnose: exit %d stdout %q stderr %q, want what a start says: %q", code, stdout, diagnosed, started)
			}
		})
	}

	for name, row := range map[string]struct {
		args []string
		want string
		code int
	}{
		"no configuration":        {nil, "-config is required\n", 2},
		"a file that is missing":  {[]string{"-config", filepath.Join(t.TempDir(), "missing.json")}, "load config: ", 1},
		"a file that is no JSON":  {[]string{"-config", file(t, "no JSON")}, "load config: ", 1},
		"a word after the option": {[]string{"-config", file(t, "{}"), "diagnose"}, "unexpected argument \"diagnose\"; usage: ags [diagnose] -config <ags.json>\n", 2},
		"another word":            {[]string{"-config", file(t, "{}"), "other"}, "unexpected argument \"other\"; usage: ags [diagnose] -config <ags.json>\n", 2},
		"an empty word":           {[]string{"-config", file(t, "{}"), ""}, "unexpected argument \"\"; usage: ags [diagnose] -config <ags.json>\n", 2},
		"two words":               {[]string{"-config", file(t, "{}"), "one", "two"}, "unexpected argument \"one\"; usage: ags [diagnose] -config <ags.json>\n", 2},
		"an option that is none":  {[]string{"-other"}, "flag provided but not defined: -other\n", 2},
		"a question for help":     {[]string{"-config", file(t, "{}"), "-h"}, "Usage of ", 0},
	} {
		t.Run(name, func(t *testing.T) {
			var started string
			for _, word := range [][]string{nil, {"diagnose"}} {
				args := append(word, row.args...)
				if stdout, stderr, code := StartRulesRunCommand(t, bin, args...); code != row.code || stdout != "" || !strings.HasPrefix(stderr, row.want) {
					t.Errorf("ags %q: exit %d stdout %q stderr %q, want exit %d and %q", args, code, stdout, stderr, row.code, row.want)
				} else if word == nil {
					started = stderr
				} else if stderr != started {
					t.Errorf("ags %q says %q, want what a start says: %q", args, stderr, started)
				}
			}
		})
	}
}

// TestAGSDiagnoseRunsBesideAGS: it passes while a program has the port, does not
// go there, and signs once.
func TestAGSDiagnoseRunsBesideAGS(t *testing.T) {
	t.Parallel()
	bin := StartRulesBuildBinary(t, "execution-substrate/cmd/ags")
	fixture := newTLSFixture(t)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := StartRulesAGSConfig(fixture)
	cfg.HTTP.Port = taken.Addr().(*net.TCPAddr).Port
	path := StartRulesWriteConfig(t, cfg)

	before := fixture.agsStore.Signatures()
	stdout, stderr, code := StartRulesRunCommand(t, bin, "diagnose", "-config", path)
	if want := fmt.Sprintf("AGS can start with %s; port %d itself was not tried, so it can still be taken or not allowed\n", path, cfg.HTTP.Port); code != 0 || stdout != want || ownWords(stderr) != "" {
		t.Fatalf("diagnose: exit %d stdout %q stderr %q, want exit 0 and %q", code, stdout, stderr, want)
	}
	if made := fixture.agsStore.Signatures() - before; made != 1 {
		t.Errorf("diagnose had the store sign %d times, want 1", made)
	}
	if err := taken.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := taken.Accept(); err == nil {
		_ = conn.Close()
		t.Error("diagnose went to the configured port")
	}
	if _, stderr, code := StartRulesRunCommand(t, bin, "-config", path); code != 1 || !strings.HasPrefix(ownWords(stderr), "start app: listen: ") {
		t.Fatalf("a start at a port that is taken: exit %d stderr %q, want start app: listen: ", code, stderr)
	}
	if err := taken.Close(); err != nil {
		t.Fatal(err)
	}
}
