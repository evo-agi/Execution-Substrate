package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// vaultResetHost is a stand-in host for whole runs of the reset helper: a
// Vault config, an empty raft directory and a CA file, and in front of PATH
// a systemctl, a sudo and a vault. calls lists, in order, every systemctl
// command that is not "show", every raft move and every vault command with
// the connection settings that the vault command got.
type vaultResetHost struct {
	bin, config, raft, ca, calls, summary string
}

// vaultCLISettings is the end of a line in calls when the Vault CLI got addr
// and ca and nothing else that changes where it connects or what it accepts.
func vaultCLISettings(addr, ca string) string {
	return fmt.Sprintf(" addr=%s cacert=%s skip=unset agent=unset token=unset\n", addr, ca)
}

func newVaultResetHost(t *testing.T) vaultResetHost {
	t.Helper()
	dir := t.TempDir()
	h := vaultResetHost{
		bin:     t.TempDir(),
		config:  filepath.Join(dir, "vault.hcl"),
		raft:    filepath.Join(dir, "raft"),
		ca:      filepath.Join(dir, "ca.pem"),
		calls:   filepath.Join(dir, "calls"),
		summary: filepath.Join(dir, "summary", "vault-workload-auth-summary.json"),
	}
	// The helper reads a summary only below folders that nobody else can
	// change, whatever the umask of the test run.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(h.raft, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.ca, []byte("a CA certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.writeConfig(t, "https://127.0.0.1:8200", "")
	writeExecutable(t, h.bin, "sudo", "#!/bin/sh\nexec \"$@\"\n")
	writeExecutable(t, h.bin, "pgrep", "#!/bin/sh\nexit 1\n")
	writeExecutable(t, h.bin, "systemctl", `#!/bin/sh
case "$*" in
  *--property=ExecStart*) echo "{ path=/usr/bin/vault ; argv[]=/usr/bin/vault server -config=$CONFIG ; }" ;;
  *--property=ActiveState*) echo inactive ;;
  show*) ;;
  *) echo "systemctl $*" >>"$CALLS" ;;
esac
`)
	writeExecutable(t, h.bin, "vault", `#!/bin/sh
echo "vault $* addr=${VAULT_ADDR-unset} cacert=${VAULT_CACERT-unset} skip=${VAULT_SKIP_VERIFY-unset} agent=${VAULT_AGENT_ADDR-unset} token=${VAULT_TOKEN-unset}" >>"$CALLS"
[ -z "${VAULT_IS_DOWN-}" ] || exit 1
case "$*" in
  "operator unseal") : >"$CALLS.unsealed" ;;
  "status -format=json")
    if [ -e "$CALLS.unsealed" ]; then echo '{"initialized":true,"sealed":false}'; else echo '{"initialized":true,"sealed":true}'; exit 2; fi ;;
esac
`)
	return h
}

// writeConfig writes a Vault config with this api_addr and these further
// lines in its listener.
func (h vaultResetHost) writeConfig(t *testing.T, apiAddr, listenerLines string) {
	t.Helper()
	config := fmt.Sprintf("api_addr = %q\nstorage \"raft\" {\n  path = %q\n}\nlistener \"tcp\" {\n  address = \"127.0.0.1:8200\"\n%s}\n", apiAddr, h.raft, listenerLines)
	if err := os.WriteFile(h.config, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
}

// run runs the helper's main with args, as an operator who types the
// confirmation phrase and presses Enter at every other prompt. Three things
// differ from a run on the host: standard input is no terminal, the raft
// directory is neither checked nor moved (its own tests do that), and no
// time passes between two looks at Vault.
func (h vaultResetHost) run(t *testing.T, env []string, args ...string) (output string, ok bool, calls string) {
	t.Helper()
	program := `set -euo pipefail
source "$HELPER"
VAULT_WORKLOAD_AUTH_SUMMARY_PATH="$SUMMARY"
require_tty() { :; }
require_vault_owned_raft_dir() { :; }
replace_raft_directory() { echo "move raft" >>"$CALLS"; }
sleep() { :; }
main "$@"
`
	cmd := exec.Command("/bin/bash", append([]string{"-c", program, "bash"}, args...)...)
	cmd.Dir = t.TempDir()
	cmd.Env = append([]string{
		"PATH=" + h.bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + cmd.Dir,
		"HELPER=" + filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh"),
		"CONFIG=" + h.config, "CALLS=" + h.calls, "SUMMARY=" + h.summary,
	}, env...)
	cmd.Stdin = strings.NewReader("RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n")
	if len(args) > 0 && args[0] == "--unseal-only" {
		cmd.Stdin = strings.NewReader("\n")
	}
	combined, err := cmd.CombinedOutput()
	data, readErr := os.ReadFile(h.calls)
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	return string(combined), err == nil, string(data)
}

// The Vault CLI runs only when it will check Vault's certificate with a CA
// file. Without one, or with an address that has no certificate, the modes
// that handle the unseal key refuse before they change anything, and dry-run
// says so and leaves Vault alone. Settings in the operator's environment
// change none of this.
func TestRemoteAlphaResetDisposableVaultRunsNoVaultCommandWithoutACertificateCheck(t *testing.T) {
	t.Parallel()

	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	const noFile = "found no CA file to check Vault's certificate with, so nothing was sent to Vault; run remote_alpha_reset_disposable_vault.sh on the host with --vault-cacert <file>"
	unreadable := func(path string) string {
		return me.Username + " cannot read a CA file at " + path + " to check Vault's certificate with, so nothing was sent to Vault; run remote_alpha_reset_disposable_vault.sh on the host with --vault-cacert <file>"
	}
	notHTTPS := func(addr string) string {
		return "the Vault address " + addr + " does not start with https://, so Vault's certificate cannot be checked and nothing was sent to it; run remote_alpha_reset_disposable_vault.sh on the host with --vault-addr https://<host>:<port>"
	}
	type row struct {
		name string
		// prepare changes the host and returns further arguments and the reason expected.
		prepare func(t *testing.T, h vaultResetHost) (args []string, want string)
	}
	rows := []row{
		{"no CA file", func(t *testing.T, h vaultResetHost) ([]string, string) { return nil, noFile }},
		{"missing CA file", func(t *testing.T, h vaultResetHost) ([]string, string) {
			return []string{"--vault-cacert", h.ca + ".gone"}, unreadable(h.ca + ".gone")
		}},
		{"missing CA file named in the config", func(t *testing.T, h vaultResetHost) ([]string, string) {
			h.writeConfig(t, "https://127.0.0.1:8200", fmt.Sprintf("  tls_client_ca_file = %q\n", h.ca+".gone"))
			return nil, unreadable(h.ca + ".gone")
		}},
		{"folder as CA file", func(t *testing.T, h vaultResetHost) ([]string, string) {
			return []string{"--vault-cacert", h.raft}, unreadable(h.raft)
		}},
		{"http address in the config", func(t *testing.T, h vaultResetHost) ([]string, string) {
			h.writeConfig(t, "http://127.0.0.1:8200", "")
			return []string{"--vault-cacert", h.ca}, notHTTPS("http://127.0.0.1:8200")
		}},
		{"listener without TLS", func(t *testing.T, h vaultResetHost) ([]string, string) {
			h.writeConfig(t, "", "  tls_disable = true\n")
			return []string{"--vault-cacert", h.ca}, notHTTPS("http://127.0.0.1:8200")
		}},
		{"http address given", func(t *testing.T, h vaultResetHost) ([]string, string) {
			return []string{"--vault-cacert", h.ca, "--vault-addr", "http://127.0.0.1:8200"}, notHTTPS("http://127.0.0.1:8200")
		}},
		{"socket address given", func(t *testing.T, h vaultResetHost) ([]string, string) {
			return []string{"--vault-cacert", h.ca, "--vault-addr", "unix:///run/vault.sock"}, notHTTPS("unix:///run/vault.sock")
		}},
	}
	if os.Geteuid() != 0 {
		// Root reads every file, so only another user can see this row.
		rows = append(rows, row{"CA file that the operator cannot read", func(t *testing.T, h vaultResetHost) ([]string, string) {
			if err := os.Chmod(h.ca, 0); err != nil {
				t.Fatal(err)
			}
			return []string{"--vault-cacert", h.ca}, unreadable(h.ca)
		}})
	}
	environments := map[string][]string{
		"plain environment":            nil,
		"environment skips the checks": {"VAULT_SKIP_VERIFY=true", "VAULT_AGENT_ADDR=http://127.0.0.1:8100"},
	}
	for _, tc := range rows {
		for envName, env := range environments {
			for _, mode := range []string{"--unseal-only", "--execute-reset", "--dry-run"} {
				t.Run(strings.ReplaceAll(tc.name+"/"+envName+"/"+mode, " ", "_"), func(t *testing.T) {
					t.Parallel()
					h := newVaultResetHost(t)
					args, want := tc.prepare(t, h)
					if err := os.Mkdir(filepath.Dir(h.summary), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(h.summary, []byte(`{"checked_at":"then","vault":{"sealed":true}}`), 0o600); err != nil {
						t.Fatal(err)
					}
					output, ok, calls := h.run(t, env, append([]string{mode}, args...)...)
					if calls != "" {
						t.Fatalf("the helper went on without a certificate check:\n%s\n%s", calls, output)
					}
					if mode == "--dry-run" {
						want := "[WARN] Vault status not checked: " + want + "\n[WARN] Latest workload-auth summary observed checked_at=then initialized=unknown sealed=true "
						if !ok || !strings.Contains(output, want) || !strings.Contains(output, "[INFO] Dry-run complete; no host mutation was performed.\n") {
							t.Fatalf("got ok=%v\n%s\nwant a complete dry-run with %q", ok, output, want)
						}
						return
					}
					if ok || output != "[ERROR] "+want+"\n" {
						t.Fatalf("got ok=%v\n%s\nwant only the refusal %q", ok, output, want)
					}
				})
			}
		}
	}
}

// With a CA file that the operator can read, wherever it was named, every
// Vault command gets that file and the https address, and none of the
// settings in the operator's environment that would send the unseal key
// elsewhere or skip the certificate check.
func TestRemoteAlphaResetDisposableVaultGivesEveryVaultCommandTheCAFile(t *testing.T) {
	t.Parallel()

	const addr = "https://127.0.0.1:8200"
	sources := map[string]func(t *testing.T, h vaultResetHost) (env, args []string){
		"given": func(t *testing.T, h vaultResetHost) ([]string, []string) {
			return nil, []string{"--vault-cacert", h.ca}
		},
		"given, over the environment": func(t *testing.T, h vaultResetHost) ([]string, []string) {
			return []string{"VAULT_CACERT=" + h.ca + ".gone"}, []string{"--vault-cacert", h.ca}
		},
		"environment, over the config": func(t *testing.T, h vaultResetHost) ([]string, []string) {
			h.writeConfig(t, addr, fmt.Sprintf("  tls_client_ca_file = %q\n", h.ca+".gone"))
			return []string{"VAULT_CACERT=" + h.ca}, nil
		},
		"config": func(t *testing.T, h vaultResetHost) ([]string, []string) {
			h.writeConfig(t, addr, fmt.Sprintf("  tls_client_ca_file = %q\n", h.ca))
			return nil, nil
		},
		"config with tls_ca_file": func(t *testing.T, h vaultResetHost) ([]string, []string) {
			h.writeConfig(t, addr, fmt.Sprintf("  tls_ca_file = %q\n", h.ca))
			return nil, nil
		},
	}
	modes := map[string][]string{
		"--unseal-only": {"systemctl start vault.service", "vault status -format=json", "vault status -format=json", "vault operator unseal", "vault status -format=json"},
		"--execute-reset": {"move raft", "systemctl start vault.service", "vault status -format=json",
			"vault operator init -key-shares=1 -key-threshold=1", "vault operator unseal", "vault status -format=json"},
		"--dry-run": {"vault status -format=json"},
	}
	for source, prepare := range sources {
		for mode, commands := range modes {
			t.Run(strings.ReplaceAll(source, " ", "_")+"/"+mode, func(t *testing.T) {
				t.Parallel()
				h := newVaultResetHost(t)
				env, args := prepare(t, h)
				env = append(env, "VAULT_SKIP_VERIFY=true", "VAULT_AGENT_ADDR=http://127.0.0.1:8100", "VAULT_TOKEN=a-token")
				want := ""
				for _, command := range commands {
					want += command
					if strings.HasPrefix(command, "vault ") {
						want += vaultCLISettings(addr, h.ca)
					} else {
						want += "\n"
					}
				}
				output, ok, calls := h.run(t, env, append([]string{mode}, args...)...)
				if !ok || calls != want {
					t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s", ok, calls, want, output)
				}
			})
		}
	}
}

// A certificate that the CA file does not vouch for looks to the helper like
// a Vault that does not answer. It then asks for no key, and names the CA
// file as a possible cause.
func TestRemoteAlphaResetDisposableVaultAsksForNoKeyWhenVaultDoesNotAnswer(t *testing.T) {
	t.Parallel()

	h := newVaultResetHost(t)
	output, ok, calls := h.run(t, []string{"VAULT_IS_DOWN=1"}, "--unseal-only", "--vault-cacert", h.ca)
	want := "[ERROR] Vault CLI did not become reachable at https://127.0.0.1:8200; if Vault runs there, check that its certificate was signed by the CA in " + h.ca + ", or give the right one with --vault-cacert <file>\n"
	if ok || !strings.HasSuffix(output, want) {
		t.Fatalf("got ok=%v\n%s\nwant it to end with %q", ok, output, want)
	}
	if strings.Contains(calls, "operator") {
		t.Fatalf("the helper went on to the unseal key:\n%s", calls)
	}
}

func TestRemoteAlphaResetDisposableVaultDocsNameTheCertificateRule(t *testing.T) {
	t.Parallel()

	section := compactDocSection(t, mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), "### Disposable Vault reset/rebootstrap helper", "### Remote Vault evidence")
	assertContainsAll(t, "reset helper docs section", section,
		"run the Vault CLI only against an `https://` address and with a CA file that the operator can read, so that Vault's certificate is always checked before the CLI sends anything.",
		"The CA file is the one named by `--vault-cacert`, else by `VAULT_CACERT`, else by `tls_client_ca_file` or `tls_ca_file` in Vault's config.",
		"Without such an address or file, `--execute-reset` and `--unseal-only` refuse before they change anything, and `--dry-run` says so and does not ask Vault for its status.",
		"The helper drops `VAULT_SKIP_VERIFY` and `VAULT_AGENT_ADDR` from its environment.",
		"The operator routes pass neither `--vault-cacert` nor `--vault-addr`: when the helper refuses there, run it directly on the host with the option that its message names",
	)

	cmd := exec.Command("/bin/bash", filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh"), "--help")
	cmd.Dir = executionSubstrateRepoRoot
	help, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	assertContainsAll(t, "reset helper help", compactText(string(help)),
		"Defaults to VAULT_ADDR, config api_addr, or listener. Must start with https://.",
		"Vault's certificate is always checked with it: without a CA file you can read, --execute-reset and --unseal-only refuse, and --dry-run does not ask Vault for its status.",
	)
}
