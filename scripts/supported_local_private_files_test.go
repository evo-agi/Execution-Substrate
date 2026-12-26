package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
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

const supportedLocalSetupFolderStub = `source "$1"
uname() { echo Linux; }
nothing() { :; }
for step in require_command stop_background_process stop_vault_dev_listener detect_docker_bridge_gateway \
  $(compgen -A function preflight_supported_local_setup_); do
  eval "${step}() { nothing; }"
done
provision_supported_local_execution_roots() { exit 0; }
umask "$2"
setup
`

func runSupportedLocalSetupToFolders(t *testing.T, workspace, umask string) (string, error) {
	t.Helper()
	command := exec.Command("/bin/bash", "-c", supportedLocalSetupFolderStub, "bash", repoPath("scripts/72_supported_local_setup.sh"), umask)
	command.Dir = repoPath(".")
	command.Env = append(os.Environ(), "SUPPORTED_LOCAL_PROOF_DIR="+filepath.Join(workspace, "proof"))
	output, err := command.CombinedOutput()
	return string(output), err
}

func TestSupportedLocalSetupMakesPrivateFolders(t *testing.T) {
	folders := []string{
		"proof",
		"proof/tls",
		"proof/ars-storage",
		"proof/bin",
		"proof/logs",
		"proof/workdirs",
		"proof/downloads",
		"proof/spire",
	}
	for _, umask := range []string{"022", "002", "077"} {
		t.Run("umask "+umask, func(t *testing.T) {
			workspace := clientPrivateTempDir(t)
			output, err := runSupportedLocalSetupToFolders(t, workspace, umask)
			if err != nil {
				t.Fatalf("setup: %v\n%s", err, output)
			}
			for _, name := range folders {
				info, err := os.Lstat(filepath.Join(workspace, name))
				if err != nil {
					t.Fatalf("lstat %s: %v", name, err)
				}
				if !info.IsDir() || info.Mode() != os.ModeDir|0o700 {
					t.Errorf("%s has mode %v, want a folder with mode 0700", name, info.Mode())
				}
			}
		})
	}

	t.Run("an earlier wider proof folder is narrowed", func(t *testing.T) {
		workspace := clientPrivateTempDir(t)
		proof := filepath.Join(workspace, "proof")
		if err := os.Mkdir(proof, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(proof, 0o755); err != nil {
			t.Fatal(err)
		}
		output, err := runSupportedLocalSetupToFolders(t, workspace, "022")
		if err != nil {
			t.Fatalf("setup: %v\n%s", err, output)
		}
		info, err := os.Lstat(proof)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode() != os.ModeDir|0o700 {
			t.Errorf("proof has mode %v, want a folder with mode 0700", info.Mode())
		}
	})

	for _, kind := range []string{"file", "link"} {
		t.Run("proof is a "+kind, func(t *testing.T) {
			workspace := clientPrivateTempDir(t)
			proof := filepath.Join(workspace, "proof")
			if kind == "file" {
				if err := os.WriteFile(proof, []byte("before\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				target := filepath.Join(workspace, "target")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, proof); err != nil {
					t.Fatal(err)
				}
			}
			output, err := runSupportedLocalSetupToFolders(t, workspace, "022")
			want := "is not a real folder: remove it and run the setup again"
			if err == nil || !strings.Contains(output, want) {
				t.Fatalf("setup: %v, output %q; want a refusal saying %q", err, output, want)
			}
		})
	}
}

func TestSupportedLocalSetupNestedFoldersUseFixedModes(t *testing.T) {
	want := map[string]os.FileMode{
		"spire":                0o700,
		"spire/server":         0o700,
		"spire/agent":          0o700,
		"spire-server":         0o700,
		"spire-server/private": 0o700,
		"spire-agent":          0o700,
		"spire-agent/public":   0o755,
		"spire-data":           0o700,
		"spire-data/server":    0o700,
		"spire-data/agent":     0o700,
	}
	for _, umask := range []string{"022", "002", "077"} {
		t.Run("umask "+umask, func(t *testing.T) {
			s := newSigningKeyRenderSetup(t)
			output, err := s.bash(`umask ` + umask + `
write_spire_configs "$SUPPORTED_LOCAL_PROOF_DIR"`)
			if err != nil {
				t.Fatalf("write_spire_configs: %v\n%s", err, output)
			}
			for name, mode := range want {
				info, err := os.Lstat(filepath.Join(s.proof, name))
				if err != nil {
					t.Fatalf("lstat %s: %v", name, err)
				}
				if !info.IsDir() || info.Mode() != os.ModeDir|mode {
					t.Errorf("%s has mode %v, want a folder with mode %04o", name, info.Mode(), mode)
				}
			}
		})
	}

	t.Run("an earlier wider folder is narrowed", func(t *testing.T) {
		s := newSigningKeyRenderSetup(t)
		server := filepath.Join(s.proof, "spire-data", "server")
		if err := os.MkdirAll(server, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(server, 0o755); err != nil {
			t.Fatal(err)
		}
		output, err := s.bash(`umask 022
write_spire_configs "$SUPPORTED_LOCAL_PROOF_DIR"`)
		if err != nil {
			t.Fatalf("write_spire_configs: %v\n%s", err, output)
		}
		info, err := os.Lstat(server)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode() != os.ModeDir|0o700 {
			t.Errorf("spire-data/server has mode %v, want a folder with mode 0700", info.Mode())
		}
	})
}

func TestSupportedLocalSetupRefusesAnExistingProofFolder(t *testing.T) {
	s := newSigningKeyRenderSetup(t)
	output, err := s.bash(`preflight_supported_local_setup_execution_roots`)
	want := "is left from an earlier proof: remove it, or choose another SUPPORTED_LOCAL_PROOF_DIR"
	if err == nil || !strings.Contains(output, want) {
		t.Fatalf("preflight_supported_local_setup_execution_roots: %v, output %q; want a refusal saying %q", err, output, want)
	}
}

func TestSupportedLocalVaultDevFolderIsNarrowed(t *testing.T) {
	s, run := supportedLocalSecretHost(t)
	output, err := run(`start_vault_dev_server "$P/logs/vault-dev.log" "$P/vault-dev.pid" secret-root-token host.example`)
	if err != nil || strings.Contains(output, "chmod") {
		t.Fatalf("start_vault_dev_server: %v, output %q; want success without a chmod", err, output)
	}
	for _, name := range []string{"tls", "tls/vault-dev"} {
		info, err := os.Lstat(filepath.Join(s.proof, name))
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode() != os.ModeDir|0o700 {
			t.Errorf("%s has mode %v, want a folder with mode 0700", name, info.Mode())
		}
	}
}

func TestSupportedLocalVaultPolicyFolderIsPrivate(t *testing.T) {
	s := newSigningKeyRenderSetup(t)
	output, err := s.bash(`umask 022
ensure_vault_auth_mount() { :; }
ensure_vault_kv_v2_mount() { :; }
vault_with_proof_env() { :; }
configure_vault_dev_target "$SUPPORTED_LOCAL_PROOF_DIR" https://127.0.0.1:1 token value proof-secrets/data/first api_key second`)
	if err != nil {
		t.Fatalf("configure_vault_dev_target: %v\n%s", err, output)
	}
	info, err := os.Lstat(filepath.Join(s.proof, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode() != os.ModeDir|0o700 {
		t.Errorf("vault has mode %v, want a folder with mode 0700", info.Mode())
	}
	if err := os.Chmod(filepath.Join(s.proof, "vault"), 0o755); err != nil {
		t.Fatal(err)
	}
	output, err = s.bash(`umask 077
ensure_vault_auth_mount() { :; }
ensure_vault_kv_v2_mount() { :; }
vault_with_proof_env() { :; }
configure_vault_dev_target "$SUPPORTED_LOCAL_PROOF_DIR" https://127.0.0.1:1 token value proof-secrets/data/first api_key second`)
	if err != nil {
		t.Fatalf("configure_vault_dev_target: %v\n%s", err, output)
	}
	info, err = os.Lstat(filepath.Join(s.proof, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode() != os.ModeDir|0o700 {
		t.Errorf("vault has mode %v after narrowing, want a folder with mode 0700", info.Mode())
	}
}

func TestSupportedLocalSigningFolderUsesPrivateMode(t *testing.T) {
	s := newSigningKeyRenderSetup(t)
	bin := t.TempDir()
	fakeGo := `#!/bin/sh
if [ "$1" = "version" ]; then
  echo "go version go1.26.12 linux/amd64"
  exit 0
fi
if [ "$1" = "run" ] && [ "$2" = "./scripts/internal/signingkeygen" ]; then
  printf '{}\n' > "$4"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fakeGo), 0o700); err != nil {
		t.Fatal(err)
	}
	pathEnv := "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")
	for _, umask := range []string{"022", "002", "077"} {
		t.Run("umask "+umask, func(t *testing.T) {
			output, err := s.bash(`umask `+umask+`
generate_supported_local_signing_keys "$SUPPORTED_LOCAL_PROOF_DIR"`, pathEnv)
			if err != nil {
				t.Fatalf("generate_supported_local_signing_keys: %v\n%s", err, output)
			}
			info, err := os.Lstat(s.signingDir())
			if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
				t.Fatalf("signing folder = %v (err=%v), want a directory of mode 0700", info, err)
			}
		})
	}
	if err := os.Chmod(s.signingDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	output, err := s.bash(`umask 022
generate_supported_local_signing_keys "$SUPPORTED_LOCAL_PROOF_DIR"`, pathEnv)
	if err != nil {
		t.Fatalf("generate_supported_local_signing_keys: %v\n%s", err, output)
	}
	info, err := os.Lstat(s.signingDir())
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("signing folder = %v (err=%v), want a directory of mode 0700 after narrowing", info, err)
	}
}
