package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// vaultResetHost is a stand-in host for whole runs of the reset helper: a
// Vault config, an empty raft directory and a CA file, and in front of PATH
// a systemctl, a sudo and a vault. calls lists, in order, every systemctl
// command that is not "show", every raft move and every vault command with
// the whole environment that it got, except PATH. Vault answers while its unit
// runs. Files beside calls change that: with ".down" nothing answers, with
// ".other" another Vault answers at the address all the time, and ".ends"
// says what goes wrong after the move (see vaultResetEnds).
type vaultResetHost struct {
	bin, config, raft, ca, calls, summary string
	// typed is what the operator types.
	typed string
}

// vaultResetEnds is a shell function for the stand-ins. "ends <step> <pid>"
// reads the file .ends, "<step> failure" or "<step> <signal>": at that step
// the command fails, or the helper (pid) gets the signal.
const vaultResetEnds = `ends() {
  case "$(cat "$CALLS.ends" 2>/dev/null)" in
    "$1 failure") exit 1 ;;
    "$1 "*) kill -s "$(cut -d ' ' -f 2 "$CALLS.ends")" "$2" ;;
  esac
}
`

// vaultCLISettings is the end of a line in calls when the Vault CLI got this
// address, this CA file, an empty home and, besides more, nothing else.
func vaultCLISettings(addr, ca string, more ...string) string {
	settings := append([]string{"HOME=/nonexistent", "TERM=dumb", "VAULT_ADDR=" + addr, "VAULT_CACERT=" + ca}, more...)
	return " [" + strings.Join(settings, " ") + "]\n"
}

// vaultResetAddr is the address of Vault in the config of a vaultResetHost.
const vaultResetAddr = "https://127.0.0.1:8200"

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
		typed:   "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n",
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
	h.writeConfig(t, vaultResetAddr, "")
	// As on a host where sudo asks for a password: "sudo -n" fails. The only
	// python3 that the helper runs with sudo is the move, which has its own tests.
	writeExecutable(t, h.bin, "sudo", `#!/bin/sh
case "$1" in
  -n) exit 1 ;;
  cat) exec cat "$CONFIG.as-root" ;;
  python3) : >"$CALLS.moved"; echo "move raft" >>"$CALLS"; exit 0 ;;
esac
SUDO_UID=1000 exec "$@"
`)
	writeExecutable(t, h.bin, "pgrep", "#!/bin/sh\nexit 1\n")
	// After the move, the operator presses Ctrl-C at every stop. A command is in
	// calls once it has ended, so a stop that overtakes the start shows there.
	writeExecutable(t, h.bin, "systemctl", "#!/bin/sh\n"+vaultResetEnds+`
case "$*" in
  *--property=ExecStart*) echo "{ path=/usr/bin/vault ; argv[]=/usr/bin/vault server -config=$CONFIG ; }" ;;
  *--property=ActiveState*) echo "${ACTIVE_STATE-inactive}" ;;
  show*) ;;
  *)
    [ -n "${SUDO_UID-}" ] || { echo "systemctl $* needs sudo"; exit 1; }
    call="systemctl $*"
    trap 'echo "$call" >>"$CALLS"' EXIT
    if [ -e "$CALLS.moved" ]; then
      [ "$1" != stop ] || kill -s INT "$PPID" "$$"
      ends "$1" "$PPID"
      [ "$1" != start ] || [ ! -e "$CALLS.ends" ] || sleep 0.3
    fi
    case "$1" in start) : >"$CALLS.up" ;; stop) rm -f "$CALLS.up" ;; esac ;;
esac
`)
	writeExecutable(t, h.bin, "vault", "#!/bin/sh\n"+vaultResetEnds+`
CALLS='`+h.calls+`'
# The shell adds the names that the grep drops.
echo "vault $* [$(env | grep -Ev '^(PATH|PWD|OLDPWD|SHLVL|_|CALLS)=' | LC_ALL=C sort | paste -sd ' ' -)]" >>"$CALLS"
[ ! -e "$CALLS.down" ] || exit 1
[ -e "$CALLS.up" ] || [ -e "$CALLS.other" ] || exit 1
initialized=true
[ ! -e "$CALLS.moved" ] || [ -e "$CALLS.initialized" ] || initialized=false
case "$*" in
  "operator init "*) ends init "$PPID"; : >"$CALLS.initialized" ;;
  "operator unseal") : >"$CALLS.unsealed" ;;
  "status -format=json")
    if [ -e "$CALLS.unsealed" ]; then echo '{"initialized":true,"sealed":false}'; else echo '{"initialized":'"$initialized"',"sealed":true}'; exit 2; fi ;;
esac
`)
	return h
}

// writeConfig writes a Vault config with this api_addr and these further
// lines in its listener.
func (h vaultResetHost) writeConfig(t *testing.T, apiAddr, listenerLines string) {
	t.Helper()
	config := fmt.Sprintf("api_addr = %q\nstorage \"raft\" {\n  path = %q\n}\nlistener \"tcp\" {\n  address = \"127.0.0.1:8200\"\n%s}\n", apiAddr, h.raft, listenerLines)
	for _, path := range []string{h.config, h.config + ".as-root"} {
		if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// writeSummary writes the last recorded status of Vault.
func (h vaultResetHost) writeSummary(t *testing.T) {
	t.Helper()
	if err := os.Mkdir(filepath.Dir(h.summary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.summary, []byte(`{"checked_at":"then","vault":{"sealed":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// status is the line in calls for one look at Vault with the CA file h.ca.
func (h vaultResetHost) status() string {
	return "vault status -format=json" + vaultCLISettings(vaultResetAddr, h.ca)
}

// noAnswer is what the helper says when Vault never answers.
func (h vaultResetHost) noAnswer() string {
	return "[ERROR] Vault CLI did not become reachable at " + vaultResetAddr + "; if Vault runs there, check that its certificate names that address and was signed by the CA in " + h.ca + ", or give the right one with --vault-cacert <file>\n"
}

// mark writes text to the file beside calls with this ending; see
// vaultResetHost.
func (h vaultResetHost) mark(t *testing.T, ending, text string) {
	t.Helper()
	if err := os.WriteFile(h.calls+ending, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// run runs the helper's main with args, as an operator who types h.typed:
// the confirmation phrase, and Enter at every other prompt. Three things
// differ from a run on the host: standard input is no terminal, the raft
// directory is neither checked nor moved (its own tests do that), and no
// time passes between two looks at Vault.
func (h vaultResetHost) run(t *testing.T, env []string, args ...string) (output string, ok bool, calls string) {
	t.Helper()
	program := "set -euo pipefail\n" + vaultResetEnds + `
source "$HELPER"
VAULT_WORKLOAD_AUTH_SUMMARY_PATH="$SUMMARY"
require_tty() { :; }
require_vault_owned_raft_dir() { :; }
sleep() { ends wait "$$"; }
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
	cmd.Stdin = strings.NewReader(h.typed)
	for _, setting := range env {
		if setting == "ACTIVE_STATE=active" {
			h.mark(t, ".up", "")
		}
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
		{"http address with https in its path", func(t *testing.T, h vaultResetHost) ([]string, string) {
			return []string{"--vault-cacert", h.ca, "--vault-addr", "http://127.0.0.1:8200/https://"}, notHTTPS("http://127.0.0.1:8200/https://")
		}},
		{"address of a scheme that begins with https", func(t *testing.T, h vaultResetHost) ([]string, string) {
			return []string{"--vault-cacert", h.ca, "--vault-addr", "https+unix://run"}, notHTTPS("https+unix://run")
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
					h.writeSummary(t)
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
// Vault command gets that file, the https address and an empty home. Of the
// operator's other settings it gets only the client certificate.
func TestRemoteAlphaResetDisposableVaultGivesEveryVaultCommandTheCAFile(t *testing.T) {
	t.Parallel()

	const inConfig, given, inEnvironment = "https://127.0.0.1:8200", "https://given.test:8200", "https://environment.test:8200"
	type source struct {
		addr string
		// more is what the Vault CLI gets besides the address, the CA file and an empty home.
		more []string
		// needsSudo says that only root can read the config, so dry-run finds no CA file.
		needsSudo bool
		prepare   func(t *testing.T, h vaultResetHost) (env, args []string)
	}
	sources := map[string]source{
		"given": {addr: inConfig, prepare: func(t *testing.T, h vaultResetHost) ([]string, []string) {
			return nil, []string{"--vault-cacert", h.ca}
		}},
		"given, over the environment": {addr: given, prepare: func(t *testing.T, h vaultResetHost) ([]string, []string) {
			return []string{"VAULT_CACERT=" + h.ca + ".gone", "VAULT_ADDR=" + inEnvironment}, []string{"--vault-cacert", h.ca, "--vault-addr", given}
		}},
		"environment, over the config": {addr: inEnvironment, prepare: func(t *testing.T, h vaultResetHost) ([]string, []string) {
			h.writeConfig(t, inConfig, fmt.Sprintf("  tls_client_ca_file = %q\n", h.ca+".gone"))
			return []string{"VAULT_CACERT=" + h.ca, "VAULT_ADDR=" + inEnvironment}, nil
		}},
		"config": {addr: inConfig, prepare: func(t *testing.T, h vaultResetHost) ([]string, []string) {
			h.writeConfig(t, inConfig, fmt.Sprintf("  tls_client_ca_file = %q\n", h.ca))
			return nil, nil
		}},
		"config with tls_ca_file": {addr: inConfig, prepare: func(t *testing.T, h vaultResetHost) ([]string, []string) {
			h.writeConfig(t, inConfig, fmt.Sprintf("  tls_ca_file = %q\n", h.ca))
			return nil, nil
		}},
		"config that only root can read": {addr: given, needsSudo: true, prepare: func(t *testing.T, h vaultResetHost) ([]string, []string) {
			h.writeConfig(t, given, fmt.Sprintf("  tls_client_ca_file = %q\n", h.ca))
			if err := os.Chmod(h.config, 0); err != nil {
				t.Fatal(err)
			}
			return nil, nil
		}},
		"client certificate": {addr: inConfig, more: []string{"VAULT_CLIENT_CERT=/me.pem", "VAULT_CLIENT_KEY=/me.key"}, prepare: func(t *testing.T, h vaultResetHost) ([]string, []string) {
			return []string{"VAULT_CLIENT_CERT=/me.pem", "VAULT_CLIENT_KEY=/me.key"}, []string{"--vault-cacert", h.ca}
		}},
	}
	reset := []string{"systemctl stop vault.service", "vault status -format=json", "move raft", "systemctl start vault.service", "vault status -format=json",
		"vault operator init -key-shares=1 -key-threshold=1", "vault operator unseal", "vault status -format=json"}
	modes := []struct {
		mode, activeState string
		commands          []string
	}{
		{"--unseal-only", "inactive", []string{"systemctl start vault.service", "vault status -format=json", "vault status -format=json", "vault operator unseal", "vault status -format=json"}},
		{"--execute-reset", "inactive", reset},
		{"--execute-reset", "active", append([]string{"vault status -format=json"}, reset...)},
		{"--dry-run", "inactive", []string{"vault status -format=json"}},
	}
	for name, source := range sources {
		for _, tc := range modes {
			if source.needsSudo && tc.mode == "--dry-run" {
				continue
			}
			t.Run(strings.ReplaceAll(name, " ", "_")+"/"+tc.mode+"/"+tc.activeState, func(t *testing.T) {
				t.Parallel()
				h := newVaultResetHost(t)
				env, args := source.prepare(t, h)
				// The Vault CLI must get none of these.
				env = append(env, "ACTIVE_STATE="+tc.activeState, "VAULT_SKIP_VERIFY=true", "VAULT_AGENT_ADDR=http://127.0.0.1:8100", "VAULT_TOKEN=a-token",
					"VAULT_TLS_SERVER_NAME=other.test", "VAULT_SRV_LOOKUP=true", "VAULT_CONFIG_PATH=/settings", "VAULT_PROXY_ADDR=http://127.0.0.1:8101",
					"VAULT_HTTP_PROXY=http://127.0.0.1:8101", "HTTPS_PROXY=http://127.0.0.1:8101", "VAULT_NAMESPACE=other",
					"HCP_AUTH_URL=https://other.test", "XDG_CONFIG_HOME=/settings", "SSL_CERT_FILE=/other.pem")
				want := ""
				for _, command := range tc.commands {
					want += command
					if strings.HasPrefix(command, "vault ") {
						want += vaultCLISettings(source.addr, h.ca, source.more...)
					} else {
						want += "\n"
					}
				}
				output, ok, calls := h.run(t, env, append([]string{tc.mode}, args...)...)
				if !ok || calls != want {
					t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s", ok, calls, want, output)
				}
			})
		}
	}
}

// A certificate that the CA file does not vouch for looks to the helper like
// a Vault that does not answer. It then asks for no key and says what to
// check. When Vault runs, a reset finds this out before it changes anything.
func TestRemoteAlphaResetDisposableVaultAsksForNoKeyWhenVaultDoesNotAnswer(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, mode, activeState string
		ok                      bool
		// calls is what the run did, output a part of what it said. After a
		// refusal without any change it said nothing else.
		calls, output func(h vaultResetHost) string
	}{
		{"unseal", "--unseal-only", "inactive", false,
			func(h vaultResetHost) string {
				return "systemctl start vault.service\n" + strings.Repeat(h.status(), 30)
			}, vaultResetHost.noAnswer},
		{"reset while Vault runs", "--execute-reset", "active", false, vaultResetHost.status,
			func(h vaultResetHost) string {
				return "[ERROR] vault.service runs, but the Vault CLI gets no answer at " + vaultResetAddr + " with the CA in " + h.ca + ", so nothing was changed; give the right CA file with --vault-cacert <file>, or if Vault hangs, stop it first with: sudo systemctl stop vault.service\n"
			}},
		{"dry-run", "--dry-run", "inactive", true, vaultResetHost.status,
			func(h vaultResetHost) string {
				return "[WARN] Vault status is unavailable from the CLI at " + vaultResetAddr + "\n[WARN] Latest workload-auth summary observed checked_at=then initialized=unknown sealed=true "
			}},
	} {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.writeSummary(t)
			h.mark(t, ".down", "")
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=" + tc.activeState}, tc.mode, "--vault-cacert", h.ca)
			if want := tc.calls(h); ok != tc.ok || calls != want {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s", ok, calls, want, output)
			}
			if want := tc.output(h); !strings.Contains(output, want) || strings.Contains(want, "nothing was changed") && output != want {
				t.Fatalf("got\n%s\nwant %q", output, want)
			}
		})
	}
}

// Anyone who reaches a Vault that is not initialized can initialize it. So a
// reset that ends between the start of the new Vault and the end of its init
// stops Vault again: after a failure, and after one signal, even when the
// operator presses Ctrl-C during that stop. A lost connection can bring two
// signals at once, so the page says not to count on the stop then.
func TestRemoteAlphaResetDisposableVaultStopsANewVaultThatIsNotInitialized(t *testing.T) {
	t.Parallel()

	const stop = "systemctl stop vault.service\n"
	started := func(h vaultResetHost) string { return stop + h.status() + "move raft\nsystemctl start vault.service\n" }
	initRan := func(h vaultResetHost) string {
		return started(h) + h.status() + "vault operator init -key-shares=1 -key-threshold=1" + vaultCLISettings(vaultResetAddr, h.ca)
	}
	stopped := func(h vaultResetHost) string {
		return "[ERROR] vault.service was stopped again, because anyone who reaches a new Vault can initialize it; the old data is in " + h.raft + ".remote-alpha-reset-backup-<time>; run --execute-reset again\n"
	}
	type row struct {
		name, ends string
		// down says that the new Vault never answers.
		down bool
		// calls is what the run did, output the last thing that it said.
		calls, output func(h vaultResetHost) string
	}
	rows := []row{
		{"no answer", "", true, func(h vaultResetHost) string { return started(h) + strings.Repeat(h.status(), 30) + stop },
			func(h vaultResetHost) string { return h.noAnswer() + stopped(h) }},
		{"start fails", "start failure", false, func(h vaultResetHost) string { return started(h) + stop }, stopped},
		{"init fails", "init failure", false, func(h vaultResetHost) string { return initRan(h) + stop }, stopped},
		{"no answer and the stop fails", "stop failure", true,
			func(h vaultResetHost) string { return started(h) + strings.Repeat(h.status(), 30) + stop },
			func(h vaultResetHost) string {
				return h.noAnswer() + "[ERROR] vault.service may still run, and anyone who reaches a new Vault can initialize it; stop it with: sudo systemctl stop vault.service\n"
			}},
	}
	for _, signal := range []string{"HUP", "INT", "QUIT", "TERM"} {
		rows = append(rows,
			row{signal + " during the start", "start " + signal, false, func(h vaultResetHost) string { return started(h) + stop }, stopped},
			row{signal + " during the wait", "wait " + signal, true, func(h vaultResetHost) string { return started(h) + h.status() + stop }, stopped},
			row{signal + " during the init", "init " + signal, false, func(h vaultResetHost) string { return initRan(h) + stop }, stopped})
	}
	backupTime := regexp.MustCompile(`(-backup-)[0-9]{8}T[0-9]{6}Z;`)
	for _, tc := range rows {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			if tc.down {
				h.mark(t, ".down", "")
			}
			h.mark(t, ".ends", tc.ends)
			// A Vault that is only starting may not answer yet, so the reset does not ask it first.
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=activating"}, "--execute-reset", "--vault-cacert", h.ca)
			if want := tc.calls(h); ok || calls != want {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s", ok, calls, want, output)
			}
			if want := tc.output(h); !strings.HasSuffix(backupTime.ReplaceAllString(output, "${1}<time>;"), want) {
				t.Fatalf("got\n%s\nwant %q at the end", output, want)
			}
		})
	}
}

// Between the start of the new Vault and its init, a reset waits for nobody:
// it asks the operator to be ready before it changes anything.
func TestRemoteAlphaResetDisposableVaultAsksForReadinessBeforeTheReset(t *testing.T) {
	t.Parallel()

	const phrase = "RESET DISPOSABLE REMOTE ALPHA VAULT\n"
	for name, tc := range map[string]struct{ typed, lastCall string }{
		"the operator leaves at the question": {phrase, ""},
		"the operator leaves after Enter":     {phrase + "\n", "vault operator init -key-shares=1 -key-threshold=1"},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.typed = tc.typed
			output, ok, calls := h.run(t, nil, "--execute-reset", "--vault-cacert", h.ca)
			lines := strings.Split(strings.TrimSpace(calls), "\n")
			if last, _, _ := strings.Cut(lines[len(lines)-1], " ["); ok || last != tc.lastCall {
				t.Fatalf("got ok=%v and the commands\n%s\nwant %q as the last one\n%s", ok, calls, tc.lastCall, output)
			}
		})
	}
}

// An address where another Vault answers would get the init, and later the
// unseal key. A reset finds that out while this host's Vault is stopped, and
// moves nothing.
func TestRemoteAlphaResetDisposableVaultRefusesTheAddressOfAnotherVault(t *testing.T) {
	t.Parallel()

	for _, activeState := range []string{"active", "inactive"} {
		t.Run(activeState, func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.mark(t, ".other", "")
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=" + activeState}, "--execute-reset", "--vault-cacert", h.ca)
			want := "systemctl stop vault.service\n" + h.status()
			if activeState == "active" {
				want = h.status() + want
			}
			if ok || calls != want {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s", ok, calls, want, output)
			}
			const refusal = "[ERROR] another Vault answers at " + vaultResetAddr + " while vault.service is stopped; nothing was moved and vault.service stays stopped; give the address of this host's Vault with --vault-addr https://<host>:<port>\n"
			if !strings.HasSuffix(output, refusal) {
				t.Fatalf("got\n%s\nwant %q at the end", output, refusal)
			}
		})
	}
}

// --unseal-only does not initialize a Vault, but says that others can.
func TestRemoteAlphaResetDisposableVaultUnsealOnlyWarnsOfAVaultThatIsNotInitialized(t *testing.T) {
	t.Parallel()

	h := newVaultResetHost(t)
	h.mark(t, ".moved", "")
	output, ok, calls := h.run(t, nil, "--unseal-only", "--vault-cacert", h.ca)
	const refusal = "[ERROR] Vault is not initialized, and anyone who reaches it can initialize it; run --execute-reset, or stop Vault with: sudo systemctl stop vault.service\n"
	if ok || strings.Contains(calls, "vault operator") || !strings.HasSuffix(output, refusal) {
		t.Fatalf("got ok=%v and the commands\n%s\n%s\nwant no vault operator command and %q at the end", ok, calls, output, refusal)
	}
}

func TestRemoteAlphaResetDisposableVaultDocsNameTheCertificateRule(t *testing.T) {
	t.Parallel()

	section := compactDocSection(t, mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), "### Disposable Vault reset/rebootstrap helper", "### Remote Vault evidence")
	assertContainsAll(t, "reset helper docs section", section,
		"run the Vault CLI only against an `https://` address and with a CA file that the operator can read, so that Vault's certificate is always checked before the CLI sends anything.",
		"The CA file is the one named by `--vault-cacert`, else by `VAULT_CACERT`, else by `tls_client_ca_file` or `tls_ca_file` in Vault's config.",
		"Without such an address or file, `--execute-reset` and `--unseal-only` refuse before they change anything, and `--dry-run` says so and does not ask Vault for its status",
		"give the Vault CLI only `PATH`, `TERM`, that address, that CA file and the operator's `VAULT_CLIENT_CERT` and `VAULT_CLIENT_KEY`, and a home folder that does not exist.",
		"No other setting of the operator reaches the CLI: no other `VAULT_*` variable, no proxy, no `~/.vault`, no saved token and no saved HCP session",
		"when Vault runs, ask it for its status before the confirmation of `--execute-reset`, and refuse when no answer comes with that address and CA file.",
		"When another Vault still answers there once the service has stopped, move nothing and leave the service stopped",
		"Ask the operator to be ready for the new key and token before the stop, and wait for nobody between the start and the init, because anyone who reaches a Vault that is not initialized can initialize it",
		"stop the new Vault again when the reset ends before that init has succeeded: no answer, a failed start or init, Ctrl-C - pause so the operator",
		"After a lost connection, do not count on that stop. The helper can end before it has stopped the new Vault. Where `sudo` needs a password, the helper cannot stop it at all: after a lost connection `sudo` asks for the password again, even when it was given shortly before. The helper also cannot stop it when it is killed outright (`kill -9`). A new Vault that was stopped starts again with the host when its service is enabled. In all of these cases, run `--execute-reset` again without delay, or keep Vault stopped with `sudo systemctl disable --now vault`.",
		"The operator routes pass neither `--vault-cacert` nor `--vault-addr`. When the helper refuses there, the operator runs it on the host with the option that its message names:",
		"keep the copy in the operator's own home, where nobody else can replace it:",
		"sudo vault operator unseal -address=https://<vault-host>:8200 -ca-cert=<vault-ca-file>",
	)

	cmd := exec.Command("/bin/bash", filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh"), "--help")
	cmd.Dir = executionSubstrateRepoRoot
	help, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	assertContainsAll(t, "reset helper help", compactText(string(help)),
		"Defaults to VAULT_ADDR, config api_addr, or listener. Must start with https://.",
		"Vault's certificate is always checked with it: without a CA file you can read, --execute-reset and --unseal-only refuse, and --dry-run does not ask Vault for its status. Of your other Vault settings the CLI gets only VAULT_CLIENT_CERT and VAULT_CLIENT_KEY.",
	)
}
