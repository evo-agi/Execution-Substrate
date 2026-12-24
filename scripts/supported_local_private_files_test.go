package scripts_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The supported-local setup writes tokens and other secrets into files of
// its proof folder. These tests hold that each of those files is made with
// mode 0600: they run under a umask that takes nothing away, and nothing may
// change a mode, so a file that ends with mode 0600 had it from the start.

// supportedLocalSecretFile is a file that a step of the setup writes.
type supportedLocalSecretFile struct {
	path string
	// step is the setup's own call that writes the file.
	step string
	// holds is a secret that the file ends up with.
	holds string
}

var supportedLocalSecretFiles = []supportedLocalSecretFile{
	{"logs/spire-server.log", `start_spire_server "$P" "$P/logs/spire-server.log" "$P/spire-server.pid"`, "spire-server run"},
	{"spire-join-token.txt", `token="$(generate_spire_join_token "$P")"; [[ "$token" == secret-join-token ]]`, "Token: secret-join-token"},
	{"logs/spire-agent.log", `start_spire_agent "$P" secret-join-token "$P/logs/spire-agent.log" "$P/spire-agent.pid"`, "-joinToken secret-join-token"},
	{"logs/vault-dev.log", `start_vault_dev_server "$P/logs/vault-dev.log" "$P/vault-dev.pid" secret-root-token host.example`, "-dev-root-token-id=secret-root-token"},
	{"managed-secrets.conf", `write_managed_secrets_file "$P/managed-secrets.conf" https://v:1 https://v:1 v 1 secret-root-token secret-value mount path image /codex realization cred-path cred-field secret-credential`, `PROOF_CODEX_CREDENTIAL_VALUE="secret-credential"`},
}

// supportedLocalSecretHost makes a proof folder with stand-ins for SPIRE and
// Vault that print how they were started, and returns the shell text that
// runs one step in it.
func supportedLocalSecretHost(t *testing.T) (*signingKeyRenderSetup, func(step string) (string, error)) {
	t.Helper()
	s := newSigningKeyRenderSetup(t)
	bin := filepath.Join(s.proof, "bin")
	for _, dir := range []string{bin, filepath.Join(s.proof, "logs")} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"spire-server", "spire-agent", "vault"} {
		writeExecutable(t, bin, name, `#!/bin/sh
if [ "$1 $2" = "token generate" ]; then
  echo "Token: secret-join-token"
else
  echo "`+name+` $*"
fi
`)
	}
	writeExecutable(t, bin, "chmod", "#!/bin/sh\necho \"chmod $*\" >&2\nexit 1\n")
	return s, func(step string) (string, error) {
		return s.bash(`umask 000
P="$SUPPORTED_LOCAL_PROOF_DIR"
wait_for_unix_socket() { :; }
wait_for_local_tcp_listener() { :; }
`+step+`
wait`, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
}

func TestSupportedLocalSecretFilesAreMadePrivate(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	for _, file := range supportedLocalSecretFiles {
		t.Run(filepath.Base(file.path), func(t *testing.T) {
			s, run := supportedLocalSecretHost(t)
			if output, err := run(file.step); err != nil || strings.Contains(output, "chmod") {
				t.Fatalf("%v, want success without a chmod\n%s", err, output)
			}
			got := rootPathStat(t, filepath.Join(s.proof, file.path))
			if got.symlink || got.mode != 0o600 || !strings.Contains(got.bytes, file.holds) {
				t.Errorf("%s: link %v, mode %04o, content %q; want a file with mode 0600 that holds %q", file.path, got.symlink, got.mode, got.bytes, file.holds)
			}
		})
	}
}

// A name that exists already is refused before anything goes into it.
func TestSupportedLocalSecretFilesRefuseAnExistingName(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	for _, file := range supportedLocalSecretFiles {
		for _, kind := range []string{"file", "link"} {
			t.Run(filepath.Base(file.path)+" is a "+kind, func(t *testing.T) {
				s, run := supportedLocalSecretHost(t)
				path := filepath.Join(s.proof, file.path)
				existing := path
				if kind == "link" {
					existing = filepath.Join(t.TempDir(), "other")
					if err := os.Symlink(existing, path); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(existing, []byte("before\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				before := rootPathStat(t, existing)
				if output, err := run(file.step); err == nil {
					t.Errorf("the step went on: %s", output)
				}
				if after := rootPathStat(t, existing); after != before {
					t.Errorf("the step changed the existing file: %+v, was %+v", after, before)
				}
			})
		}
	}
}

// The setup starts the SPIRE agent only with the token that it just wrote.
func TestSupportedLocalSetupStopsWithoutAJoinToken(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	setup := mustRead(t, "scripts/72_supported_local_setup.sh")
	start := strings.Index(setup, "\n  spire_join_token=")
	end := strings.Index(setup, "\n  wait_for_attested_spire_agent \"${PROOF_DIR}\"")
	if start < 0 || end < start {
		t.Fatal("the setup's steps from the join token to the agent's start are not where this test looks")
	}
	for _, taken := range []bool{false, true} {
		t.Run(fmt.Sprintf("the token's name is taken: %v", taken), func(t *testing.T) {
			s, run := supportedLocalSecretHost(t)
			if taken {
				if err := os.WriteFile(filepath.Join(s.proof, "spire-join-token.txt"), []byte("before\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			output, err := run(setup[start:end])
			log, logErr := os.ReadFile(filepath.Join(s.proof, "logs", "spire-agent.log"))
			if taken && (err == nil || !os.IsNotExist(logErr)) {
				t.Errorf("%v, the agent's log %q (%v); want a stop before the agent starts\n%s", err, log, logErr, output)
			}
			if !taken && (err != nil || !strings.Contains(string(log), "-joinToken secret-join-token")) {
				t.Errorf("%v, the agent's log %q (%v); want an agent with the token\n%s", err, log, logErr, output)
			}
		})
	}
}

// The setup leaves the mode of its TLS keys to openssl.
func TestSupportedLocalLeafKeysAreMadePrivate(t *testing.T) {
	skipUnlessSupportedLocalHost(t)
	s, run := supportedLocalSecretHost(t)
	output, err := run(`openssl req -x509 -newkey rsa:2048 -nodes -keyout "$P/tls/ca-key.pem" -out "$P/tls/ca.pem" -subj /CN=test -days 1 >/dev/null 2>&1
make_leaf_certificate "$P/tls" "$P/tls/ca.pem" "$P/tls/ca-key.pem" leaf client.test DNS:client.test`)
	if err != nil || strings.Contains(output, "chmod") {
		t.Fatalf("%v, want success without a chmod\n%s", err, output)
	}
	got := rootPathStat(t, filepath.Join(s.proof, "tls", "leaf-key.pem"))
	if got.mode != 0o600 || !strings.Contains(got.bytes, "PRIVATE KEY") {
		t.Errorf("leaf-key.pem has mode %04o and %d bytes, want a private key with mode 0600", got.mode, len(got.bytes))
	}
}

func TestSupportedLocalSecretFilesDocs(t *testing.T) {
	assertContainsAll(t, "docs on the setup's secret files",
		compactText(mustRead(t, ".docs/system_overview/configuration.md")),
		"- that setup makes the SPIRE server and agent logs, the Vault dev log, `spire-join-token.txt` and `managed-secrets.conf` of the proof root as new files with mode `0600`, whatever the caller's umask, before their first byte, because each can hold a token or another secret; it stops when the name exists already",
	)
}
