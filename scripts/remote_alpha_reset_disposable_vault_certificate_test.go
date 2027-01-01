package scripts_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// vaultResetHost is a stand-in host for whole runs of the reset helper: a Vault
// config, an empty raft directory and a CA file, and in front of PATH a
// systemctl, a sudo and a vault. calls lists, in order, every systemctl command
// that is not "show", every raft move and every vault command with the whole
// environment that it got, except PATH, every service of systemd-run and every
// question whether this host's Vault answers at an address. Vault answers while
// its unit runs. Files beside calls change that: with ".down" nothing answers,
// with ".other" another Vault answers at the address all the time, with
// ".no-sudo" sudo fails where the helper asks whose Vault answers, with ".busy"
// as many looks after the unseal as it says get no answer, with ".mute" Vault
// does not say whether it is initialized, with ".late" the guard's time
// is over when Vault has started, with ".unloaded" systemd gives this load state
// once Vault has stopped, with ".renamed" this name of the unit, with
// ".renamed-late" once the guard is there, and with ".named" once Vault was
// started. With ".control-group" systemd gives this control group then, and with
// ".left" the stop leaves these processes in the file that ".processes" names. With
// ".state" systemd says this about the unit's state and job, with ".guard" an
// earlier run has left its guard, with ".restarts" something is just restarting
// that guard, with ".no-clock" the time cannot be read, with ".stops" Vault stops
// before the helper knows whose Vault answers, and ".ends" says what goes wrong
// once the guard is there (see vaultResetEnds).
type vaultResetHost struct {
	bin, config, raft, ca, calls, summary string
	// lock is the folder that a run locks, groups the one with the control groups.
	lock, groups string
	// typed is what the operator types.
	typed string
	// atStop is a shell command that the helper runs right before the first
	// command of stop_started_vault.
	atStop string
	// atQuestion are shell commands that the helper runs once the operator has
	// answered its first, second, … question.
	atQuestion [5]string
}

// What a start of Vault adds to calls before the first look at Vault, and what
// comes after a stop and after an init.
const (
	vaultResetStop       = "systemctl stop vault.service\n"
	vaultResetGuardOff   = "systemctl stop remote-alpha-vault-reset-guard-vault.service\n"
	vaultResetGuard      = "systemd-run --quiet --collect --property=Restart=on-failure --property=StartLimitIntervalSec=0 --property=RestartForceExitStatus=SIGHUP SIGINT SIGPIPE SIGTERM --property=IgnoreOnIsolate=yes --property=DefaultDependencies=no --unit=remote-alpha-vault-reset-guard-vault.service sh -c " + vaultResetGuardProgram + " sh 1180 vault.service clock VAULT_STOP GROUPS\n"
	vaultResetGuardAndUp = vaultResetGuardOff + vaultResetGuard + "systemctl start vault.service\n"
	vaultResetStart      = vaultResetGuardAndUp + "systemctl is-active --quiet remote-alpha-vault-reset-guard-vault.service\n"
	vaultResetWhose      = "whose " + vaultResetAddr + " 4711\n"
)

// vaultResetGuardProgram is the program of the guard. Its arguments are the time
// when it stops the unit, the unit, the clock, the program that stops the unit
// (VAULT_STOP) and the folder with the control groups.
const vaultResetGuardProgram = `while IFS=. read -r now rest <"$3" && [ "$now" -lt "$1" ]; do sleep 1; done; until sh -c "$4" sh "$2" "$5"; do sleep 1; done`

// vaultResetEnds is a shell function for the stand-ins. "ends <step>" reads
// the file .ends, "<step> failure" or "<step> <signal>": at that step the
// command fails, or the helper gets the signal. With "<step> gone" it fails
// because the Vault unit was removed. With "<step> all <signal>" the
// command that the helper runs gets it too, as from a terminal. With "<step>
// once" the command fails the first time only. The guard's time is over at that
// step with "<step> late", where Vault has stopped, and "<step> stopping", where
// Vault is about to. Vault stops at that step with "<step> down", and was started
// again, and answers from then on, with "<step> again" and, where the command
// fails too, with "<step> again and failure".
//
// "waits <process>..." returns once these shells sleep, so wait for their command.
// bash 5.2 can hang for ever when a SIGINT comes just before that.
const vaultResetEnds = `waits() {
  for shell in "$@"; do
    [ "$shell" != "$$" ] || continue
    until case "$(ps -o stat= -p "$shell")" in [SIT]* | "") ;; *) false ;; esac; do :; done
  done
}
ends() {
  case "$(cat "$CALLS.ends" 2>/dev/null)" in
    "$1 failure") exit 1 ;;
    "$1 once") [ -e "$CALLS.once" ] || { : >"$CALLS.once"; exit 1; } ;;
    "$1 gone") : >"$CALLS.gone"; exit 1 ;;
    "$1 late") rm "$CALLS.guard" "$CALLS.up" ;;
    "$1 down") rm "$CALLS.up" ;;
    "$1 again") echo 2 >"$CALLS.up"; rm -f "$CALLS.down" ;;
    "$1 again and failure") echo 2 >"$CALLS.up"; exit 1 ;;
    "$1 stopping") rm "$CALLS.guard"; : >"$CALLS.stopping" ;;
    "$1 all "*)
      trap - EXIT
      { sleep 0.1; waits "$(cat "$CALLS.helper")" "$PPID"; kill -s "$(cut -d ' ' -f 3 "$CALLS.ends")" "$(cat "$CALLS.helper")" "$PPID" "$$"; } &
      # Some shells ignore SIGQUIT; the real command does not.
      exec sleep 1 ;;
    "$1 "*) waits "$(cat "$CALLS.helper")"; kill -s "$(cut -d ' ' -f 2 "$CALLS.ends")" "$(cat "$CALLS.helper")" ;;
  esac
}
`

// vaultCLISettings is the end of a line in calls when the Vault CLI got this
// address, this CA file, an empty home and, besides more, nothing else.
func vaultCLISettings(addr, ca string, more ...string) string {
	settings := append([]string{"HOME=/nonexistent", "TERM=dumb", "VAULT_ADDR=" + addr, "VAULT_CACERT=" + ca}, more...)
	return " [" + strings.Join(settings, " ") + "]\n"
}

// vaultResetAddr is the address of Vault in the config of a vaultResetHost,
// and vaultResetChecked where the look whose Vault answers has found it. After
// that look every command of the Vault CLI goes there.
const (
	vaultResetAddr    = "https://127.0.0.1:8200"
	vaultResetChecked = "https://192.0.2.7:8200"
)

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
		lock:    t.TempDir(),
		groups:  filepath.Join(dir, "control groups"),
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
	// As on a host where sudo asks for a password: "sudo -n" fails. The
	// python3 programs that the helper runs with sudo have their own tests: the
	// move, and the question whose Vault answers at an address.
	writeExecutable(t, h.bin, "sudo", "#!/bin/sh\n"+vaultResetEnds+`
case "$1" in
  -n) exit 1 ;;
  cat) exec cat "$CONFIG.as-root" ;;
  python3)
    case "$4" in
      https://*)
        echo "whose $4 $5" >>"$CALLS"
        [ ! -e "$CALLS.no-sudo" ] || { echo "sudo: 3 incorrect password attempts" >&2; exit 1; }
        [ ! -e "$CALLS.other" ] || exit 3
        [ ! -e "$CALLS.stops" ] || { rm "$CALLS.up"; exit 1; }
        ends whose
        name=${4#https://}
        echo "`+vaultResetChecked+` ${name%:*}"
        exit 0 ;;
    esac
    : >"$CALLS.moved"; echo "move raft" >>"$CALLS"; exit 0 ;;
esac
ONE_SUDO=$$ SUDO_UID=1000 exec "$@"
`)
	writeExecutable(t, h.bin, "pgrep", "#!/bin/sh\nexit 1\n")
	// Between an earlier guard, this one and the start no signal must end the
	// command that sets them, nor Ctrl-Z suspend it.
	writeExecutable(t, h.bin, "systemd-run", "#!/bin/sh\n"+vaultResetEnds+`
[ -n "${SUDO_UID-}" ] || { echo "systemd-run needs sudo"; exit 1; }
printf '%s\0' "$@" >"$CALLS.guard-program"
call=systemd-run
for word in "$@"; do
  case "$word" in
    *'unit=$1 groups=$2'*) word=VAULT_STOP ;;
    "$GROUPS_FOLDER") word=GROUPS ;;
  esac
  call="$call $word"
done
echo "$call" >>"$CALLS"
[ ! -e "$CALLS.guard" ] || { echo "the guard is there already" >&2; exit 1; }
waits "$PPID"
for signal in HUP INT QUIT TERM; do kill -s "$signal" "$PPID" "$$"; done
kill -s TSTP "$PPID"
sleep 0.1
case "$(ps -o stat= -p "$PPID")" in T*) kill -s CONT "$PPID"; echo "Ctrl-Z comes between the guard and the start" >&2; exit 1 ;; esac
ends guard
echo "$ONE_SUDO" >"$CALLS.guard"
`)
	// Every signal that ends the helper comes again while it first stops Vault. A
	// command is in calls once it has ended, so a stop that overtakes the start
	// shows there.
	writeExecutable(t, h.bin, "systemctl", "#!/bin/sh\n"+vaultResetEnds+`
guard="remote-alpha-vault-reset-guard-${GUARD-vault}.service"
# The operator may give an alias. systemd knows it until it was asked for its own
# name of the unit, and then no longer, unless ALIAS says it.
if [ -e "$CALLS.id" ]; then unit="${UNIT_ID-vault.service}"; else unit="$GIVEN"; fi
state() { if [ -e "$CALLS.$1" ]; then echo active; else echo inactive; fi; }
case "$*" in
  "show remote-alpha-"* | "show $unit "* | "show ${ALIAS-$unit} "*) ;;
  "show "*"=LoadState "*) echo not-found; exit ;;
  "show "*"=ActiveState"*) echo inactive; exit ;;
  "show "*) exit ;;
esac
case "$*" in
  *--property=ExecStart*) echo "{ path=/usr/bin/vault ; argv[]=/usr/bin/vault server -config=$CONFIG ; }" ;;
  # In the middle of a restart: no process, but a job.
  "show $guard --property=ActiveState,Job "*) if [ -e "$CALLS.restarts" ]; then rm "$CALLS.restarts"; printf 'inactive\n123\n'; else state guard; echo; fi ;;
  "show remote-alpha-"*) echo "another name of the guard" ;;
  *--property=ActiveState,Job*) if [ -e "$CALLS.state" ]; then cat "$CALLS.state"; else state up; echo; fi ;;
  *--property=ActiveState*)
    if [ -e "$CALLS.state" ] && [ -e "$CALLS.stopped" ]; then head -n 1 "$CALLS.state"
    elif [ -e "$CALLS.stopping" ]; then echo deactivating
    elif [ -e "$CALLS.gone" ]; then state up
    elif [ -e "$CALLS.up" ] || [ "${ACTIVE_STATE-active}" = active ]; then state up
    else echo "$ACTIVE_STATE"; fi ;;
  # Once this run has started Vault, or without a name, systemd gives no answer, as
  # while it re-executes itself: systemctl fails. Unless .named says it.
  *--property=Id*)
    [ -n "${UNIT_ID-vault}" ] || exit 1
    [ ! -e "$CALLS.started" ] || { cat "$CALLS.named" 2>/dev/null; exit; }
    : >"$CALLS.id"
    if [ -s "$CALLS.guard" ] && [ -e "$CALLS.renamed-late" ]; then cat "$CALLS.renamed-late"
    elif [ ! -e "$CALLS.up" ] && [ -e "$CALLS.renamed" ]; then cat "$CALLS.renamed"
    else echo "${UNIT_ID-vault.service}"; fi ;;
  # Once Vault has stopped, systemd may read the unit's file again.
  *--property=LoadState*) if [ -e "$CALLS.unloaded" ] && [ ! -e "$CALLS.up" ]; then cat "$CALLS.unloaded"; else echo "${LOAD_STATE-loaded}"; fi ;;
  *--property=MainPID*) echo 4711 ;;
  *--property=ControlGroup*) cat "$CALLS.control-group" 2>/dev/null ;;
  # An enabled unit that has stopped keeps the name of its last start.
  *--property=InvocationID*) [ -n "${NO_INVOCATION-}" ] || echo "start$(cat "$CALLS.up" 2>/dev/null)" ;;
  show*) ;;
  *)
    [ -n "${SUDO_UID-}" ] || { echo "systemctl $* needs sudo"; exit 1; }
    call="systemctl $*"
    trap 'echo "$call" >>"$CALLS"' EXIT
    case "$*" in
      *" $guard")
        [ -e "$CALLS.guard" ] || { echo "no such guard" >&2; exit 5; }
        [ "$1" != stop ] || { ends guard-stop; rm "$CALLS.guard"; }
        exit 0 ;;
      *" remote-alpha-"*) echo "another name of the guard" >&2; exit 5 ;;
      *" $unit" | *" ${ALIAS-$unit}") [ ! -e "$CALLS.gone" ] || [ -e "$CALLS.up" ] || { echo "$unit is not loaded" >&2; exit 5; } ;;
      *) echo "no unit of that name" >&2; exit 5 ;;
    esac
    [ "$1" != start ] || [ "$(cat "$CALLS.guard")" = "$ONE_SUDO" ] || { echo "the guard and the start are not in one sudo" >&2; exit 1; }
    [ "$1" != start ] || : >"$CALLS.started"
    # A guard that an earlier run has left is an empty file.
    if [ -s "$CALLS.guard" ]; then
      if [ "$1" = stop ] && [ ! -e "$CALLS.stopped" ]; then
        : >"$CALLS.stopped"
        waits "$PPID"
        for signal in HUP INT QUIT TERM; do kill -s "$signal" "$PPID" "$$"; done
      fi
      ends "$1"
      [ "$1" != start ] || [ ! -e "$CALLS.ends" ] || sleep 0.3
      [ "$1" != start ] || [ ! -e "$CALLS.late" ] || rm "$CALLS.guard"
    fi
    case "$1" in start) : >"$CALLS.up" ;; stop) rm -f "$CALLS.up"; [ ! -e "$CALLS.left" ] || [ ! -e "$CALLS.started" ] || cp "$CALLS.left" "$(cat "$CALLS.processes")" ;; esac ;;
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
  "operator init "*) ends init; : >"$CALLS.initialized" ;;
  "operator unseal") : >"$CALLS.unsealed"; ends unseal ;;
  "status -format=json")
    if [ -e "$CALLS.mute" ]; then echo '{"sealed":true}'; exit 2; fi
    if [ -e "$CALLS.unsealed" ]; then
      busy=$(cat "$CALLS.busy" 2>/dev/null || echo 0)
      [ "$busy" = 0 ] || { echo "$((busy - 1))" >"$CALLS.busy"; exit 1; }
      echo '{"initialized":true,"sealed":false}'
    else echo '{"initialized":'"$initialized"',"sealed":true}'; exit 2; fi ;;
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
	return "vault status -format=json" + vaultCLISettings(vaultResetAddr, h.ca, vaultResetLookLimit)
}

// checked is what this command of the Vault CLI adds to calls once the helper
// knows whose Vault answers at the address.
func (h vaultResetHost) checked(command string) string {
	more := []string{"VAULT_TLS_SERVER_NAME=127.0.0.1"}
	if strings.HasPrefix(command, "status ") {
		more = append([]string{vaultResetLookLimit}, more...)
	}
	return "vault " + command + vaultCLISettings(vaultResetChecked, h.ca, more...)
}

// vaultResetLookLimit is the setting that ends one look at Vault.
const vaultResetLookLimit = "VAULT_CLIENT_TIMEOUT=5s"

// oneLook makes one line of the looks at Vault that follow each other: how
// many there are in a minute depends on the machine.
func (h vaultResetHost) oneLook(calls string) string {
	for strings.Contains(calls, h.status()+h.status()) {
		calls = strings.ReplaceAll(calls, h.status()+h.status(), h.status())
	}
	return calls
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
// directory is neither checked nor moved (its own tests do that), and the
// time between two looks at Vault passes only on the helper's clock.
func (h vaultResetHost) run(t *testing.T, env []string, args ...string) (output string, ok bool, calls string) {
	t.Helper()
	program := "set -euo pipefail\n" + vaultResetEnds + `
source "$HELPER"
VAULT_WORKLOAD_AUTH_SUMMARY_PATH="$SUMMARY"
[[ "$VAULT_RUN_LOCK" == /run/systemd/system ]] || exit 99
VAULT_RUN_LOCK="$LOCK"
[[ "$VAULT_GUARD_CLOCK" == /proc/uptime ]] || exit 99
VAULT_GUARD_CLOCK=clock
[[ -e "$CALLS.no-clock" ]] || echo "1000.99 5000.00" >clock
[[ "$VAULT_CONTROL_GROUPS" == /sys/fs/cgroup ]] || exit 99
VAULT_CONTROL_GROUPS="$GROUPS_FOLDER"
require_tty() { :; }
require_vault_owned_raft_dir() { :; }
command() { [[ "$*" != "-v ${MISSING:-}" ]] && builtin command "$@"; }
sleep() { SECONDS=$((SECONDS + $1 + ${SLOWER_LOOK:-0})); ends wait; }
QUESTIONS=0
read() { builtin read "$@" || return; QUESTIONS=$((QUESTIONS + 1)); local command="AT_QUESTION_$QUESTIONS"; eval "${!command}"; }
echo "$$" >"$CALLS.helper"
rm -f "$CALLS.id" "$CALLS.started"
if [[ -n "$AT_STOP" ]]; then
  body="$(declare -f stop_started_vault)"
  eval "stop_started_vault() { [[ -e \"\$CALLS.at-stop\" ]] || { : >\"\$CALLS.at-stop\"; $AT_STOP; }; ${body#*\{}"
fi
main "$@"
`
	cmd := exec.Command("/bin/bash", append([]string{"-c", program, "bash"}, args...)...)
	cmd.Dir = t.TempDir()
	cmd.Env = append([]string{
		"PATH=" + h.bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + cmd.Dir,
		"HELPER=" + filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh"),
		"CONFIG=" + h.config, "CALLS=" + h.calls, "SUMMARY=" + h.summary, "LOCK=" + h.lock, "AT_STOP=" + h.atStop, "GROUPS_FOLDER=" + h.groups,
	}, env...)
	given := "vault"
	for i, arg := range args {
		if arg == "--service-name" {
			given = args[i+1]
		}
	}
	cmd.Env = append(cmd.Env, "GIVEN="+strings.TrimSuffix(given, ".service")+".service")
	for i, command := range h.atQuestion {
		cmd.Env = append(cmd.Env, fmt.Sprintf("AT_QUESTION_%d=%s", i+1, command))
	}
	cmd.Stdin = strings.NewReader(h.typed)
	// As from a shell: Ctrl-Z does nothing to a group whose parent is gone.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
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
	const look = "vault status -format=json"
	start := append(strings.Split(strings.TrimSpace(vaultResetStart), "\n"), look, "whose")
	guardOff := strings.TrimSpace(vaultResetGuardOff)
	reset := append([]string{"systemctl stop vault.service", look, "move raft"}, start...)
	reset = append(reset, "vault operator init -key-shares=1 -key-threshold=1", guardOff, "vault operator unseal", look)
	modes := []struct {
		mode, activeState string
		commands          []string
	}{
		{"--unseal-only", "inactive", append(append([]string{}, start...), look, guardOff, "vault operator unseal", look)},
		{"--unseal-only", "active", []string{look, "whose", look, "vault operator unseal", look}},
		{"--execute-reset", "inactive", reset},
		{"--execute-reset", "active", append([]string{look, "whose"}, reset...)},
		{"--dry-run", "inactive", []string{look}},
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
					"VAULT_TLS_SERVER_NAME=other.test", "VAULT_SERVER_NAME=other.test", "VAULT_SRV_LOOKUP=true", "VAULT_CONFIG_PATH=/settings", "VAULT_PROXY_ADDR=http://127.0.0.1:8101",
					"VAULT_HTTP_PROXY=http://127.0.0.1:8101", "HTTPS_PROXY=http://127.0.0.1:8101", "VAULT_NAMESPACE=other",
					"HCP_AUTH_URL=https://other.test", "XDG_CONFIG_HOME=/settings", "SSL_CERT_FILE=/other.pem")
				want, addr := "", source.addr
				for i, command := range tc.commands {
					want += command
					more := append([]string{}, source.more...)
					if command == look {
						more = append(more, vaultResetLookLimit)
					}
					if addr == vaultResetChecked {
						name, _, _ := strings.Cut(strings.TrimPrefix(source.addr, "https://"), ":")
						more = append(more, "VAULT_TLS_SERVER_NAME="+name)
					}
					switch {
					case strings.HasPrefix(command, "vault "):
						want += vaultCLISettings(addr, h.ca, more...)
					case command == "whose":
						want += " " + source.addr + " 4711\n"
						// Only the look at the Vault that gets the key settles the address: a
						// reset looks at the old Vault too.
						if tc.mode != "--execute-reset" || i > 1 {
							addr = vaultResetChecked
						}
					default:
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
				return vaultResetStart + h.status() + vaultResetStop + vaultResetGuardOff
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
			if want := tc.calls(h); ok != tc.ok || h.oneLook(calls) != want {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s", ok, calls, want, output)
			}
			if want := tc.output(h); !strings.Contains(output, want) || strings.Contains(want, "nothing was changed") && output != want {
				t.Fatalf("got\n%s\nwant %q", output, want)
			}
		})
	}
}

// The helper waits one minute for an answer, however long each look takes.
func TestRemoteAlphaResetDisposableVaultWaitsOneMinuteForAnAnswer(t *testing.T) {
	t.Parallel()

	// The helper looks at 0, 2, … 60 seconds, or at 0, 7, … 63. A slow machine
	// adds seconds of its own, so there can be fewer looks.
	for name, tc := range map[string]struct {
		slower    string
		min, most int
	}{
		"quick looks": {"0", 20, 31},
		"slow looks":  {"5", 7, 10},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.mark(t, ".down", "")
			output, ok, calls := h.run(t, []string{"SLOWER_LOOK=" + tc.slower}, "--unseal-only", "--vault-cacert", h.ca)
			if looks := strings.Count(calls, h.status()); ok || looks < tc.min || looks > tc.most {
				t.Fatalf("got ok=%v and %d looks at Vault, want %d to %d\n%s", ok, looks, tc.min, tc.most, output)
			}
		})
	}
}

// Anyone who reaches a Vault that is not initialized can initialize it. So a
// reset that ends between the start of the new Vault and the end of its init
// stops Vault again: after a failure and after a signal, even when more
// signals come during that stop or right before it, as after a lost
// connection. A helper that ends without that stop leaves the guard, which
// is set before the start and taken back only after the stop or the init.
func TestRemoteAlphaResetDisposableVaultStopsANewVaultThatIsNotInitialized(t *testing.T) {
	t.Parallel()

	const (
		tooLong = "[ERROR] vault.service took more than 180 seconds to start\n"

		stop = vaultResetStop + vaultResetGuardOff
		why  = "[WARN] Stopping vault.service again: it may not be initialized, and then anyone who reaches it can initialize it\n"
	)
	moved := func(h vaultResetHost) string { return vaultResetStop + h.status() + "move raft\n" }
	started := func(h vaultResetHost) string { return moved(h) + vaultResetStart }
	initRan := func(h vaultResetHost) string {
		return started(h) + h.status() + vaultResetWhose + h.checked("operator init -key-shares=1 -key-threshold=1")
	}
	stopped := func(h vaultResetHost) string {
		return why + "[ERROR] vault.service was stopped again; the old data is in " + h.raft + ".remote-alpha-reset-backup-<time>; run --execute-reset again\n"
	}
	mayRun := func(h vaultResetHost) string {
		return why + "[ERROR] vault.service may still run; the old data is in " + h.raft + ".remote-alpha-reset-backup-<time>; stop it with: sudo systemctl stop vault.service\n"
	}
	type row struct {
		name string
		// ends goes into the file .ends, mark is the ending of another file with this
		// text, state goes into the file .state; see vaultResetHost.
		ends, mark, text, atStop string
		state                    *string
		// group is a control group with this many processes. The stop leaves them
		// there, or what left says: "none", or "another".
		group     string
		processes int
		left      string
		// named goes into the file .named, controlGroup into .control-group.
		named, controlGroup string
		// suspended says that these processes answer nobody afterwards.
		suspended bool
		// calls is what the run did, output the last thing that it said.
		calls, output func(h vaultResetHost) string
	}
	noAnswer := func(h vaultResetHost) string { return started(h) + h.status() + stop }
	startFails := func(h vaultResetHost) string { return moved(h) + vaultResetGuardAndUp + stop }
	startEnds := func(h vaultResetHost) string { return started(h) + stop }
	rows := []row{
		{name: "no answer", mark: ".down", calls: noAnswer, output: func(h vaultResetHost) string { return h.noAnswer() + stopped(h) }},
		{name: "no guard", ends: "guard failure", calls: func(h vaultResetHost) string { return moved(h) + vaultResetGuardOff + vaultResetGuard + stop }, output: stopped},
		{name: "no clock", mark: ".no-clock", calls: func(h vaultResetHost) string { return moved(h) + vaultResetGuardOff + stop }, output: stopped},
		{name: "start fails", ends: "start failure", calls: startFails, output: stopped},
		{name: "start takes too long", mark: ".late", calls: func(h vaultResetHost) string { return started(h) + vaultResetStop + stop },
			output: func(h vaultResetHost) string { return tooLong + stopped(h) }},
		{name: "start takes too long for a helper that was killed", mark: ".late", ends: "start KILL", calls: func(h vaultResetHost) string { return started(h) + vaultResetStop },
			output: func(vaultResetHost) string { return tooLong }},
		{name: "init fails", ends: "init failure", calls: func(h vaultResetHost) string { return initRan(h) + stop }, output: stopped},
		// The guard stays, and stops Vault later.
		{name: "no answer and the stop fails", ends: "stop failure", mark: ".down",
			calls:  func(h vaultResetHost) string { return started(h) + h.status() + vaultResetStop },
			output: func(h vaultResetHost) string { return h.noAnswer() + mayRun(h) }},
	}
	// A failed stop is no matter only when systemd says that Vault does not run and
	// has no job, such as a start that still waits.
	for name, state := range map[string]string{"with a job": "inactive\n123\n", "that still stops": "deactivating\n\n", "without an answer": ""} {
		rows = append(rows, row{name: "the stop fails for a unit " + name, ends: "stop failure", state: &state,
			calls: func(h vaultResetHost) string { return started(h) + h.status() + vaultResetStop }, mark: ".down", output: mayRun})
	}
	// systemd can lose a Vault that runs, when the names of its unit are changed. The
	// stop then ends well, or fails as for a unit that is gone, and the process runs on
	// in the control group of the name that it was started under, or below that.
	suspended := func(said string) func(h vaultResetHost) string {
		return func(h vaultResetHost) string {
			return why + said + "[ERROR] systemd did not stop process <processes> of vault.service, so it was suspended and answers nobody; the old data is in " + h.raft + ".remote-alpha-reset-backup-<time>; do not kill it; run this, also with a new name of the unit, and then restart the host: sudo systemctl disable vault.service\n"
		}
	}
	for name, tc := range map[string]struct{ ends, said string }{
		"the stop ends well": {"start failure", ""},
		"the stop fails":     {"start gone", "vault.service is not loaded\n"},
	} {
		for group, processes := range map[string]int{
			"system.slice/vault.service": 1, "a.slice/vault.service": 2, "a.slice/a-b.slice/vault.service": 1,
			"a.slice/a-b.slice/a-b-c.slice/a-b-c-d.slice/a-b-c-d-e.slice/vault.service": 1, "vault.service": 1,
			"system.slice/vault.service/main": 1, "system.slice/vault.service/a/b": 1,
		} {
			rows = append(rows, row{name: "systemd has lost Vault in " + strings.ReplaceAll(group, "/", " ") + " and " + name, ends: tc.ends,
				group: group, processes: processes, suspended: true, calls: startFails, output: suspended(tc.said)})
		}
	}
	// systemd still knows the group when Vault was started under another name.
	for _, group := range []string{"system.slice/hashicorp-vault.service", "a.slice/hashicorp-vault.service/main", "system.slice/vault.service"} {
		rows = append(rows, row{name: "systemd knows the group " + strings.ReplaceAll(group, "/", " "), ends: "start failure", group: group, processes: 1, suspended: true,
			named: "vault.service", controlGroup: "/" + strings.TrimSuffix(group, "/main"), calls: startFails, output: suspended("")})
	}
	// The groups of another unit, and those that an account or a container makes, say
	// nothing. Another unit may have got the name, or systemd give no group, or the first.
	for _, group := range []string{"system.slice/vault2.service", "system.slice/vault.service.d", "user.slice/user-1000.slice/user@1000.service/app.slice/vault.service", "system.slice/docker-1.scope/vault.service"} {
		rows = append(rows, row{name: "a process in " + strings.ReplaceAll(group, "/", " "), ends: "start failure", group: group, processes: 1, calls: startFails, output: stopped})
	}
	for name, tc := range map[string]struct{ named, controlGroup string }{
		"another unit has the name": {"other.service", "/system.slice/other.service"},
		"systemd gives no group":    {"vault.service", ""},
		"the group is the first":    {"vault.service", "/"},
	} {
		rows = append(rows, row{name: name, ends: "start failure", group: "system.slice/other.service", processes: 1, named: tc.named, controlGroup: tc.controlGroup, calls: startFails, output: stopped})
	}
	rows = append(rows,
		row{name: "an empty control group", ends: "start failure", group: "system.slice/vault.service", calls: startFails, output: stopped},
		row{name: "the stop ends the process", ends: "start failure", group: "system.slice/vault.service", processes: 1, left: "none", calls: startFails, output: stopped},
		// The guard stays then.
		row{name: "Vault is started again after the stop", ends: "start failure", group: "system.slice/vault.service", processes: 1, left: "another",
			calls: func(h vaultResetHost) string { return moved(h) + vaultResetGuardAndUp + vaultResetStop }, output: mayRun},
		row{name: "start takes too long for a helper that was killed and systemd has lost Vault", mark: ".late", ends: "start KILL", group: "system.slice/vault.service", processes: 1, suspended: true,
			calls: func(h vaultResetHost) string { return started(h) + vaultResetStop }, output: func(vaultResetHost) string { return "no such guard\n" + tooLong }})
	// The name can become an alias while sudo waits for the password of the start.
	for id, said := range map[string]string{"hashicorp-vault.service": "vault.service is now another name of hashicorp-vault.service", "": "systemd does not answer about vault.service"} {
		rows = append(rows, row{name: "at the start " + said, mark: ".renamed-late", text: id, calls: func(h vaultResetHost) string { return moved(h) + vaultResetGuardOff + vaultResetGuard + stop },
			output: func(h vaultResetHost) string { return "[ERROR] " + said + ", so it was not started\n" + stopped(h) }})
	}
	// The stop fails too when the unit was removed, but Vault does not run.
	rows = append(rows, row{name: "the unit is gone at the start", ends: "start gone", calls: startFails,
		output: func(h vaultResetHost) string {
			return why + "vault.service is not loaded\n" + strings.TrimPrefix(stopped(h), why)
		}})
	// With nobody left to read what the helper says, Vault is stopped all the same.
	rows = append(rows, row{name: "start fails unread", ends: "start failure", atStop: "exec 2> >(exec true); command sleep 0.2", calls: startFails,
		output: func(vaultResetHost) string { return "" }})
	signals := []string{"HUP", "INT", "QUIT", "TERM"}
	for _, signal := range signals {
		rows = append(rows,
			row{name: signal + " while the guard is set", ends: "guard " + signal, calls: startEnds, output: stopped},
			row{name: signal + " during the start", ends: "start " + signal, calls: startEnds, output: stopped},
			row{name: signal + " to the start too", ends: "start all " + signal,
				calls:  func(h vaultResetHost) string { return moved(h) + vaultResetGuardOff + vaultResetGuard + stop },
				output: stopped},
			row{name: signal + " during the wait", ends: "wait " + signal, mark: ".down", calls: noAnswer, output: stopped},
			row{name: signal + " during the init", ends: "init " + signal, calls: func(h vaultResetHost) string { return initRan(h) + stop }, output: stopped},
			row{name: signal + " after a failed start", ends: "start failure", atStop: "kill -s " + signal + " $$", calls: startFails, output: stopped})
		for _, second := range signals {
			rows = append(rows, row{name: signal + " and " + second, ends: "start " + signal, atStop: "kill -s " + second + " $$", calls: startEnds, output: stopped})
		}
	}
	backupTime := regexp.MustCompile(`(-backup-)[0-9]{8}T[0-9]{6}Z;`)
	for _, tc := range rows {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.atStop = tc.atStop
			if tc.mark != "" {
				h.mark(t, tc.mark, tc.text)
			}
			if tc.state != nil {
				h.mark(t, ".state", *tc.state)
			}
			if tc.named != "" {
				h.mark(t, ".named", tc.named+"\n")
				h.mark(t, ".control-group", tc.controlGroup+"\n")
			}
			processes := waitingProcesses(t, tc.processes)
			if tc.group != "" {
				file := controlGroup(t, h.groups, tc.group, processes)
				h.mark(t, ".processes", file)
				switch tc.left {
				case "none":
					h.mark(t, ".left", "")
				case "another":
					processes = append(processes, waitingProcesses(t, 1)...)
					h.mark(t, ".left", processes[1]+"\n")
				}
			}
			h.mark(t, ".ends", tc.ends)
			// A Vault that is only starting may not answer yet, so the reset does not ask it first.
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=activating"}, "--execute-reset", "--vault-cacert", h.ca)
			if want := tc.calls(h); ok || h.oneLook(calls) != want {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s", ok, calls, want, output)
			}
			if want := strings.ReplaceAll(tc.output(h), "<processes>", strings.Join(processes, " ")); !strings.HasSuffix(backupTime.ReplaceAllString(output, "${1}<time>;"), want) {
				t.Fatalf("got\n%s\nwant %q at the end", output, want)
			}
			for _, process := range processes {
				if got := isSuspended(t, process, tc.suspended); got != tc.suspended {
					t.Fatalf("process %s is suspended: %v, want %v\n%s", process, got, tc.suspended, output)
				}
			}
		})
	}
}

// waitingProcesses starts this many processes, which end with the test, and gives
// their numbers in order.
func waitingProcesses(t *testing.T, count int) []string {
	t.Helper()
	var numbers []int
	for range count {
		cmd := exec.Command("cat")
		cmd.Dir = t.TempDir()
		if _, err := cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		numbers = append(numbers, cmd.Process.Pid)
	}
	slices.Sort(numbers)
	var processes []string
	for _, number := range numbers {
		processes = append(processes, strconv.Itoa(number))
	}
	return processes
}

// controlGroup makes a control group with these processes below the folder groups,
// and gives the file that lists them. The groups above it have no process.
func controlGroup(t *testing.T, groups, name string, processes []string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(groups, name), 0o755); err != nil {
		t.Fatal(err)
	}
	for above := filepath.Dir(name); above != "."; above = filepath.Dir(above) {
		if err := os.WriteFile(filepath.Join(groups, above, "cgroup.procs"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list := filepath.Join(groups, name, "cgroup.procs")
	if err := os.WriteFile(list, []byte(strings.Join(processes, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return list
}

// isSuspended says whether the process is suspended. When it should be, it gets a
// moment for that.
func isSuspended(t *testing.T, process string, want bool) bool {
	t.Helper()
	dir := t.TempDir()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		cmd := exec.Command("ps", "-o", "stat=", "-p", process)
		cmd.Dir = dir
		state, err := cmd.Output()
		if err != nil {
			t.Fatalf("process %s has ended: %v", process, err)
		}
		if got := strings.HasPrefix(strings.TrimSpace(string(state)), "T"); got || !want || time.Now().After(deadline) {
			return got
		}
	}
}

// vaultStopProgram gives the program that stops Vault, as it is in the helper.
func vaultStopProgram(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("/bin/bash", "-c", `source "$1"; printf %s "$VAULT_STOP"`, "bash", filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh"))
	cmd.Dir = t.TempDir()
	program, err := cmd.Output()
	if err != nil || len(program) == 0 {
		t.Fatalf("no program: %v", err)
	}
	return string(program)
}

// Once Vault is initialized, the helper takes the guard back, also one that an
// earlier run has left. It never ends well while systemd still stops Vault, or
// has stopped it: then that is the last thing that it says. A reset says it
// first right after the init, and lets the operator store the key.
func TestRemoteAlphaResetDisposableVaultEndsWellOnlyWhenVaultStaysUp(t *testing.T) {
	t.Parallel()

	const (
		pending = "systemd may stop vault.service within 180 seconds; call that off with: sudo systemctl stop remote-alpha-vault-reset-guard-vault.service, then run --unseal-only\n"
		down    = "vault.service does not stay up, probably because remote-alpha-vault-reset-guard-vault.service has stopped it; run --unseal-only\n"
		store   = "[WARN] Store the newly printed unseal key and root token in your private password manager now.\n"
	)
	for _, tc := range []struct {
		name, mode, ends string
		// marks are the endings of further files; see vaultResetHost.
		marks []string
		// said is what the helper warns of before the operator stores the key,
		// and says at the end when it does not end well.
		said            string
		ok, guard, asks bool
	}{
		{name: "the guard stops Vault during the init", mode: "--execute-reset", ends: "init late", said: down},
		{name: "Vault is stopping after the init", mode: "--execute-reset", ends: "init stopping", said: down},
		{name: "the guard cannot be taken back", mode: "--execute-reset", ends: "guard-stop failure", said: pending, guard: true},
		{name: "the guard is taken back the second time", mode: "--execute-reset", ends: "guard-stop once", said: pending, ok: true, asks: true},
		{name: "an earlier guard", mode: "--unseal-only", marks: []string{".guard"}, ok: true, asks: true},
		{name: "an earlier guard that is just restarting", mode: "--unseal-only", marks: []string{".guard", ".restarts"}, ok: true, asks: true},
		{name: "an earlier guard that cannot be taken back", mode: "--unseal-only", marks: []string{".guard"}, ends: "guard-stop failure", said: pending, guard: true},
		{name: "an earlier guard has just told systemd to stop Vault", mode: "--unseal-only", marks: []string{".guard", ".stopping"}, said: down},
		{name: "an earlier guard of a Vault that is not initialized", mode: "--unseal-only", marks: []string{".guard", ".moved"}, guard: true,
			said: "Vault is not initialized, and anyone who reaches it can initialize it; run --execute-reset, or stop Vault with: sudo systemctl stop vault.service\n"},
	} {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			for _, mark := range tc.marks {
				h.mark(t, mark, "")
			}
			h.mark(t, ".ends", tc.ends)
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=active"}, tc.mode, "--vault-cacert", h.ca)
			_, err := os.Stat(h.calls + ".guard")
			if guard, asks := err == nil, strings.Contains(calls, "vault operator unseal "); ok != tc.ok || guard != tc.guard || asks != tc.asks {
				t.Fatalf("got ok=%v, guard left=%v, asked for the key=%v; want %v, %v, %v\n%s\n%s", ok, guard, asks, tc.ok, tc.guard, tc.asks, calls, output)
			}
			if !tc.ok && !strings.HasSuffix(output, "[ERROR] "+tc.said) {
				t.Fatalf("got\n%s\nwant %q at the end", output, tc.said)
			}
			if warned := strings.Contains(output, "[WARN] "+tc.said+store); warned != (tc.mode == "--execute-reset") {
				t.Fatalf("got\n%s\nwant the warning %q before the key is stored: %v", output, tc.said, tc.mode == "--execute-reset")
			}
		})
	}
}

// While the helper waits for the operator, its Vault may end, and another process
// may listen at the address. So the helper asks for the key only when the Vault
// that it has looked at has run ever since, and does not end well when that Vault
// ends while the CLI asks for the key.
func TestRemoteAlphaResetDisposableVaultGivesTheKeyOnlyToTheVaultThatItChecked(t *testing.T) {
	t.Parallel()

	const (
		before = "[ERROR] vault.service has stopped or was started again since it was checked, so the key was not asked for; run --unseal-only\n"
		during = "[ERROR] vault.service has stopped or was started again while the key was asked for, so another process may have the key; look at: systemctl status vault.service\n"

		verified = "[INFO] Vault sealed=false verified.\n"
	)
	for mode, question := range map[string]int{"--unseal-only": 1, "--execute-reset": 4} {
		for _, tc := range []struct{ name, env, atQuestion, ends, want string }{
			{"started again once it was looked at", "ACTIVE_STATE=active", "", "whose again", before},
			{"stops before", "ACTIVE_STATE=active", "ends question", "question down", before},
			{"started again before", "ACTIVE_STATE=active", "ends question", "question again", before},
			{"systemd does not name its start", "NO_INVOCATION=1", "", "", before},
			{"stops during", "ACTIVE_STATE=active", "", "unseal down", during},
			{"started again during", "ACTIVE_STATE=active", "", "unseal again", during},
			{"started again during an unseal that fails", "ACTIVE_STATE=active", "", "unseal again and failure", during},
			{"runs and the unseal fails", "ACTIVE_STATE=active", "", "unseal failure", ""},
			{"started again before it was looked at", "ACTIVE_STATE=activating", "", "wait again", verified},
			{"runs", "ACTIVE_STATE=active", "", "", verified},
		} {
			t.Run(mode+"/"+strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
				t.Parallel()
				h := newVaultResetHost(t)
				h.mark(t, ".ends", tc.ends)
				if tc.ends == "wait again" {
					h.mark(t, ".down", "")
				}
				h.atQuestion[question-1] = tc.atQuestion
				output, ok, calls := h.run(t, []string{tc.env}, mode, "--vault-cacert", h.ca)
				wantOK, wantAsks := tc.want == verified, tc.want != before
				if asks := strings.Contains(calls, h.checked("operator unseal")); ok != wantOK || asks != wantAsks {
					t.Fatalf("got ok=%v, asked for the key=%v; want %v, %v\n%s\n%s", ok, asks, wantOK, wantAsks, calls, output)
				}
				if said := strings.HasSuffix(output, tc.want) || ok && strings.Contains(output, tc.want); !said || !ok && strings.Contains(output, "sealed=false verified") {
					t.Fatalf("got\n%s\nwant %q", output, tc.want)
				}
			})
		}
	}
}

// The guard stops Vault at its time, also when it was restarted since: the time
// does not begin again. "systemctl stop" fails while systemd re-executes itself,
// so the guard asks again until Vault is stopped: nothing else would stop it. A stop
// of a unit that systemd no longer knows always fails. So the guard also ends when
// Vault does not run and has no job: it must not stop one that is installed later.
func TestRemoteAlphaResetDisposableVaultGuardStopsVaultAtItsTime(t *testing.T) {
	t.Parallel()

	const (
		wait, stop = "sleep 1\n", "stop vault.service\n"
		// What systemd says when the unit was removed, when it runs, when its start
		// still waits for something, and nothing, as while it re-executes itself.
		removed, runs, starts, silent = "inactive\n", "active\n", "inactive\n123\n", ""
	)
	// With the failures "killed" the first stop ends the program that asked for it.
	for _, tc := range []struct{ name, clock, failures, state, want string }{
		{"set", "1000.99 5000.00", "0", runs, wait + wait + wait + stop},
		{"restarted", "1002.00 5000.00", "0", runs, wait + stop},
		{"restarted at its time", "1003.00 5000.00", "0", runs, stop},
		{"restarted after its time", "12000.00 5000.00", "0", runs, stop},
		{"no clock", "", "0", runs, stop},
		{"one stop fails", "1003.00 5000.00", "1", runs, stop + wait + stop},
		{"two stops fail", "1003.00 5000.00", "2", runs, stop + wait + stop + wait + stop},
		{"a stop fails and systemd does not answer", "1003.00 5000.00", "1", silent, stop + wait + stop},
		{"a stop fails while the start still waits", "1003.00 5000.00", "1", starts, stop + wait + stop},
		{"a stop fails while Vault stops", "1003.00 5000.00", "1", "deactivating\n", stop + wait + stop},
		{"a stop fails while Vault is started again after a crash", "1003.00 5000.00", "1", "activating\n", stop + wait + stop},
		{"the unit was removed", "1003.00 5000.00", "1000", removed, stop},
		{"the unit was removed before its time", "1001.00 5000.00", "1000", removed, wait + wait + stop},
		{"the program that stops is killed", "1003.00 5000.00", "killed", runs, stop + wait + stop},
	} {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			bin, dir := t.TempDir(), t.TempDir()
			if tc.clock != "" {
				if err := os.WriteFile(filepath.Join(dir, "clock"), []byte(tc.clock+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			writeExecutable(t, bin, "sleep", `#!/bin/sh
echo "sleep $*" >>said
[ ! -e clock ] || { IFS=. read -r now rest <clock; echo "$((now + $1)).$rest" >clock; }
`)
			if err := os.WriteFile(filepath.Join(dir, "state"), []byte(tc.state), 0o600); err != nil {
				t.Fatal(err)
			}
			writeExecutable(t, bin, "systemctl", `#!/bin/sh
case "$*" in
  "show vault.service --property=ActiveState,Job --value") cat state; exit ;;
  show*) exit ;;
esac
echo "$*" >>said
[ `+tc.failures+` = killed ] || { [ "$(grep -c stop said)" -gt `+tc.failures+` ]; exit; }
[ "$(grep -c stop said)" != 1 ] || kill -s KILL "$PPID"
`)
			// Whatever systemd says, it may have lost Vault, and a process is left.
			processes := waitingProcesses(t, 1)
			controlGroup(t, filepath.Join(dir, "groups"), "system.slice/vault.service", processes)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", vaultResetGuardProgram, "sh", "1003", "vault.service", "clock", vaultStopProgram(t), "groups")
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
			output, err := cmd.CombinedOutput()
			if got, _ := os.ReadFile(filepath.Join(dir, "said")); err != nil || string(got) != tc.want {
				t.Fatalf("got %q (%v, %s), want %q", got, err, output, tc.want)
			}
			if !isSuspended(t, processes[0], true) {
				t.Fatalf("a Vault that systemd has lost still runs when the guard has ended\n%s", output)
			}
		})
	}
}

// A run that has not ended may stop Vault later, or take back the guard of
// another run. So nothing begins before it has ended, not even a question of
// sudo, where a run can wait as well.
func TestRemoteAlphaResetDisposableVaultRefusesWhileAnotherRunHasNotEnded(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"--unseal-only", "--execute-reset", "--dry-run"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			// The helper would refuse this address as soon as it had read it.
			h.writeConfig(t, "http://127.0.0.1:8200", "")
			another, err := os.Open(h.lock)
			if err != nil {
				t.Fatal(err)
			}
			defer another.Close()
			// Only a lock that no two runs can hold is refused beside a shared one.
			if err := syscall.Flock(int(another.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			output, ok, calls := h.run(t, nil, mode, "--vault-cacert", h.ca)
			if mode == "--dry-run" {
				if !ok {
					t.Fatalf("dry-run changes nothing, so it need not wait:\n%s", output)
				}
				return
			}
			want := "[ERROR] another run of this helper has not ended, so nothing was changed; end it first, its process is shown by: sudo fuser -v " + h.lock + "\n"
			if ok || calls != "" || output != want {
				t.Fatalf("got ok=%v and the commands\n%s\n%s\nwant only %q", ok, calls, output, want)
			}
			if err := os.Remove(h.lock); err != nil {
				t.Fatal(err)
			}
			output, ok, calls = h.run(t, nil, mode, "--vault-cacert", h.ca)
			want = "[ERROR] cannot open " + h.lock + ", so nothing was changed; run this on the host whose systemd runs vault.service\n"
			if ok || calls != "" || output != want {
				t.Fatalf("got ok=%v and the commands\n%s\n%s\nwant only %q", ok, calls, output, want)
			}
		})
	}
}

// A run keeps every other run out from its first question to its last step,
// and no longer.
func TestRemoteAlphaResetDisposableVaultKeepsOtherRunsOutToItsEnd(t *testing.T) {
	t.Parallel()

	const look = `look() {
  if python3 -I -c 'import fcntl, os, sys; fcntl.flock(os.open(sys.argv[1], os.O_RDONLY), fcntl.LOCK_EX | fcntl.LOCK_NB)' "$LOCK" 2>/dev/null; then echo "another run may begin"; else echo "no other run may begin"; fi
}
print_mac_refresh_command() { look; }
`
	for mode, looks := range map[string]int{"--execute-reset": 5, "--unseal-only": 2} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.atQuestion = [5]string{look + "look", "look", "look", "look", "look"}
			output, ok, _ := h.run(t, nil, mode, "--vault-cacert", h.ca)
			if got := strings.Count(output, "no other run may begin"); !ok || got != looks || strings.Contains(output, "another run may begin") {
				t.Fatalf("got ok=%v, and %d of %d times no other run may begin\n%s", ok, got, looks, output)
			}
			another, err := os.Open(h.lock)
			if err != nil {
				t.Fatal(err)
			}
			defer another.Close()
			if err := syscall.Flock(int(another.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatalf("no other run may begin after the end: %v", err)
			}
		})
	}
}

// Once Vault is initialized, a signal at a later question ends only the helper.
func TestRemoteAlphaResetDisposableVaultKeepsAnInitializedVaultAfterASignal(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		mode     string
		question int
	}{{"--unseal-only", 1}, {"--execute-reset", 3}, {"--execute-reset", 4}} {
		for _, signal := range []string{"HUP", "INT", "QUIT", "TERM"} {
			t.Run(fmt.Sprintf("%s/question_%d/%s", tc.mode, tc.question, signal), func(t *testing.T) {
				t.Parallel()
				h := newVaultResetHost(t)
				// Some shells ignore SIGQUIT.
				h.atQuestion[tc.question-1] = "kill -s " + signal + " $$; exit 1"
				output, ok, calls := h.run(t, []string{"ACTIVE_STATE=inactive"}, tc.mode, "--vault-cacert", h.ca)
				if _, err := os.Stat(h.calls + ".up"); ok || err != nil || !strings.HasSuffix(calls, vaultResetGuardOff) {
					t.Fatalf("got ok=%v, Vault runs: %v, and the commands\n%s\nwant the end %q\n%s", ok, err == nil, calls, vaultResetGuardOff, output)
				}
			})
		}
	}
}

// Each unit has a guard of its own, whatever alias of it the operator gives.
// So a run for another Vault does not take back the guard of this one. The
// stand-in for systemctl gives no name once Vault has started, and the helper has
// to find its guard again all the same.
func TestRemoteAlphaResetDisposableVaultNamesTheGuardAfterTheUnit(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ given, id, unit, guard string }{
		"another unit":              {"vault2", "vault2.service", "vault2.service", "vault2"},
		"an alias":                  {"hashicorp-vault.service", "vault.service", "vault.service", "vault"},
		"an instance of a template": {"vault@2", "vault@2.service", "vault@2.service", "vault@2"},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			output, ok, calls := h.run(t, []string{"UNIT_ID=" + tc.id, "GUARD=" + tc.guard}, "--unseal-only", "--vault-cacert", h.ca, "--service-name", tc.given)
			want := strings.NewReplacer("reset-guard-vault", "reset-guard-"+tc.guard, "vault.service", tc.unit).Replace(vaultResetStart + h.status() + vaultResetWhose + h.checked("status -format=json") + vaultResetGuardOff)
			if !ok || !strings.HasPrefix(calls, want) {
				t.Fatalf("got ok=%v and the commands\n%s\nwant first\n%s\n%s", ok, calls, want, output)
			}
		})
	}

	t.Run("an_alias_whose_start_is_undone", func(t *testing.T) {
		t.Parallel()
		h := newVaultResetHost(t)
		h.mark(t, ".down", "")
		output, ok, calls := h.run(t, nil, "--unseal-only", "--vault-cacert", h.ca, "--service-name", "hashicorp-vault")
		if want := vaultResetStop + vaultResetGuardOff; ok || !strings.HasSuffix(calls, want) {
			t.Fatalf("got ok=%v and the commands\n%s\nwant last\n%s\n%s", ok, calls, want, output)
		}
	})

	// systemd names a unit that it does not know too. The guard of one could never
	// stop it, and would stop a Vault that is installed later.
	const (
		silent  = "[ERROR] systemd does not answer about hashicorp-vault.service, so nothing was changed; run this helper again\n"
		unknown = "[ERROR] systemd knows no unit hashicorp-vault.service, so nothing was changed; give the name of this host's Vault unit with --service-name <name>\n"
		// The name was right, so another one is no help.
		broken = "[ERROR] systemd cannot start hashicorp-vault.service (its load state is %s), so nothing was changed; repair the unit, which is shown by: systemctl status hashicorp-vault.service\n"
	)
	for _, mode := range []string{"--unseal-only", "--execute-reset"} {
		for _, activeState := range []string{"active", "inactive"} {
			// The unit's file can also be removed while Vault runs.
			missing := unknown
			if activeState == "active" {
				missing = fmt.Sprintf(broken, "not-found")
			}
			for name, tc := range map[string]struct{ env, want string }{
				"no answer":            {"UNIT_ID=", silent},
				"no answer the second": {"LOAD_STATE=", silent},
				"not installed":        {"LOAD_STATE=not-found", missing},
				"masked":               {"LOAD_STATE=masked", fmt.Sprintf(broken, "masked")},
				"a broken unit file":   {"LOAD_STATE=bad-setting", fmt.Sprintf(broken, "bad-setting")},
			} {
				t.Run(strings.ReplaceAll(name, " ", "_")+"/"+mode+"/"+activeState, func(t *testing.T) {
					t.Parallel()
					h := newVaultResetHost(t)
					output, ok, calls := h.run(t, []string{"UNIT_ID=hashicorp-vault.service", tc.env, "ACTIVE_STATE=" + activeState}, mode, "--vault-cacert", h.ca, "--service-name", "hashicorp-vault")
					if ok || output != tc.want || calls != "" {
						t.Fatalf("got ok=%v, the commands %q and\n%s\nwant no command and\n%s", ok, calls, output, tc.want)
					}
				})
			}
		}
		// "systemctl stop" takes a pattern, "systemctl start" does not.
		for _, pattern := range []string{"vaul?", "*vault", "[v]ault.service"} {
			t.Run("the_pattern_"+pattern+"/"+mode, func(t *testing.T) {
				t.Parallel()
				h := newVaultResetHost(t)
				output, ok, calls := h.run(t, []string{"ACTIVE_STATE=active"}, mode, "--vault-cacert", h.ca, "--service-name", pattern)
				want := "[ERROR] " + strings.TrimSuffix(pattern, ".service") + ".service is a pattern, so nothing was changed; give the name of this host's Vault unit with --service-name <name>\n"
				if ok || output != want || calls != "" {
					t.Fatalf("got ok=%v, the commands %q and\n%s\nwant no command and\n%s", ok, calls, output, want)
				}
			})
		}
	}
}

// The page tells the operator to stop Vault by the name that the helper shows. An
// alias would do harm there, so the dry run shows systemd's own name too, or else the
// given one.
func TestRemoteAlphaResetDisposableVaultDryRunShowsTheOwnNameOfTheUnit(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ given, id, want string }{
		"an alias":     {"hashicorp-vault", "vault.service", "vault.service"},
		"its own name": {"vault", "vault.service", "vault.service"},
		"no answer":    {"hashicorp-vault", "", "hashicorp-vault.service"},
		"a pattern":    {"vaul?", "vault.service", "vaul?.service"},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			output, ok, _ := h.run(t, []string{"UNIT_ID=" + tc.id}, "--dry-run", "--vault-config-path", h.config, "--vault-cacert", h.ca, "--service-name", tc.given)
			if want := "[INFO] Vault unit: " + tc.want + "\n"; !ok || !strings.Contains(output, want) {
				t.Fatalf("got ok=%v and\n%s\nwant %q", ok, output, want)
			}
		})
	}
}

// The operator gives an alias of the Vault unit, the helper is killed before the
// init, and the alias goes, or names another unit, while the guard waits. The
// guard stops the Vault that the helper has started all the same, and no other unit.
func TestRemoteAlphaResetDisposableVaultGuardStopsTheUnitBehindAnAlias(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"--unseal-only", "--execute-reset"} {
		for name, alias := range map[string]string{"stays": "vault.service", "is removed": "", "names another unit": "other.service"} {
			t.Run(mode+"/"+strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
				t.Parallel()
				h := newVaultResetHost(t)
				h.mark(t, ".ends", "start KILL")
				output, ok, calls := h.run(t, []string{"ACTIVE_STATE=inactive", "ALIAS=hashicorp-vault.service"}, mode, "--vault-cacert", h.ca, "--service-name", "hashicorp-vault")
				_, up := os.Stat(h.calls + ".up")
				_, waits := os.Stat(h.calls + ".guard")
				if ok || up != nil || waits != nil || strings.Contains(calls, "vault operator") {
					t.Fatalf("got ok=%v and the commands\n%s\nwant a helper that was killed right after the start\n%s", ok, calls, output)
				}
				data, err := os.ReadFile(h.calls + ".guard-program")
				if err != nil {
					t.Fatal(err)
				}
				// The program begins after the settings of systemd-run. The signals are one setting.
				guard, signals := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00"), false
				for strings.HasPrefix(guard[0], "-") {
					signals = signals || guard[0] == "--property=RestartForceExitStatus=SIGHUP SIGINT SIGPIPE SIGTERM"
					guard = guard[1:]
				}
				// systemd would put a setting of its own there.
				if strings.Contains(string(data), "${") {
					t.Fatalf("systemd would change the guard's program:\n%s", data)
				}
				if !signals {
					t.Fatalf("the guard's settings do not name the signals as one:\n%q", data)
				}

				// Two units run: each has a file. The file alias says what the alias names.
				bin, dir := t.TempDir(), t.TempDir()
				for file, text := range map[string]string{"vault.service": "", "other.service": "", "alias": alias, "clock": "5000.00 1.00\n"} {
					if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				writeExecutable(t, bin, "systemctl", `#!/bin/sh
for unit; do :; done
[ "$unit" != hashicorp-vault.service ] || unit="$(cat alias)"
case "$1" in
  stop) [ -f "./$unit" ] || exit 5; rm "$unit" ;;
  show) if [ -f "./$unit" ]; then echo active; else echo inactive; fi ;;
esac
`)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, guard[0], guard[1:]...)
				cmd.Dir = dir
				cmd.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}
				said, err := cmd.CombinedOutput()
				_, vault := os.Stat(filepath.Join(dir, "vault.service"))
				_, other := os.Stat(filepath.Join(dir, "other.service"))
				if err != nil || !os.IsNotExist(vault) || other != nil {
					t.Fatalf("the guard ended with %v; Vault is stopped: %v, the other unit runs: %v; want a stopped Vault and an other unit that runs\n%q\n%s", err, os.IsNotExist(vault), other == nil, guard, said)
				}
			})
		}
	}
}

// While Vault runs, systemd may not know yet that the unit's file was removed,
// masked or broken, or got another name, with the old one as a link. It reads the
// file again once Vault has stopped. It could then not start a new one, or the start
// and the guard would use an alias. So the reset asks again then, before it moves the
// data.
func TestRemoteAlphaResetDisposableVaultMovesNothingWithoutAUnitToStart(t *testing.T) {
	t.Parallel()

	const (
		silent = "[ERROR] systemd does not answer about vault.service, so nothing was moved and Vault stays stopped; run this helper again\n"
		broken = "[ERROR] systemd cannot start vault.service (its load state is %s), so nothing was moved and Vault stays stopped; repair the unit, which is shown by: systemctl status vault.service\n"
	)
	type row struct{ mark, text, want string }
	rows := map[string]row{
		"no name":      {".renamed", "", silent},
		"another name": {".renamed", "hashicorp-vault.service\n", "[ERROR] vault.service is now another name of hashicorp-vault.service, so nothing was moved and Vault stays stopped; run this helper again\n"},
	}
	for state, want := range map[string]string{"": silent, "not-found": fmt.Sprintf(broken, "not-found"), "masked": fmt.Sprintf(broken, "masked"), "bad-setting": fmt.Sprintf(broken, "bad-setting")} {
		rows["load state "+state] = row{".unloaded", state, want}
	}
	for name, tc := range rows {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.mark(t, tc.mark, tc.text)
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=active"}, "--execute-reset", "--vault-cacert", h.ca)
			if wantCalls := h.status() + vaultResetWhose + vaultResetStop + h.status(); ok || calls != wantCalls || !strings.HasSuffix(output, tc.want) {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s\nwant %q at the end", ok, calls, wantCalls, output, tc.want)
			}
		})
	}
}

// Vault may be busy right after the unseal, and one look takes 5 seconds at most.
// So the helper looks again for a minute. It ends well only when the Vault that it
// has unsealed has run ever since and says so.
func TestRemoteAlphaResetDisposableVaultWaitsForABusyVaultAfterTheUnseal(t *testing.T) {
	t.Parallel()

	const verified = "[INFO] Vault sealed=false verified.\n"
	for _, mode := range []string{"--unseal-only", "--execute-reset"} {
		for name, tc := range map[string]struct {
			busy, ends, slower, want string
			// min and most are how many looks there may be after the unseal.
			min, most int
		}{
			"answers at once":            {"0", "", "0", verified, 1, 1},
			"answers the fourth look":    {"3", "", "0", verified, 4, 4},
			"never answers":              {"1000", "", "0", "[ERROR] Vault status was unavailable after unseal\n", 20, 31},
			"never answers, slow looks":  {"1000", "", "5", "[ERROR] Vault status was unavailable after unseal\n", 7, 10},
			"is started again meanwhile": {"3", "wait again", "0", "[ERROR] vault.service has stopped or was started again before it said that it is unsealed; run --unseal-only\n", 4, 4},
		} {
			t.Run(mode+"/"+strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
				t.Parallel()
				h := newVaultResetHost(t)
				h.mark(t, ".busy", tc.busy)
				h.mark(t, ".ends", tc.ends)
				output, ok, calls := h.run(t, []string{"ACTIVE_STATE=active", "SLOWER_LOOK=" + tc.slower}, mode, "--vault-cacert", h.ca)
				_, after, _ := strings.Cut(calls, h.checked("operator unseal"))
				looks := strings.Count(after, h.checked("status -format=json"))
				if ok != (tc.want == verified) || !strings.Contains(output, tc.want) || !ok && !strings.HasSuffix(output, tc.want) || strings.Contains(output, verified) != ok {
					t.Fatalf("got ok=%v and\n%s\nwant %q", ok, output, tc.want)
				}
				if looks < tc.min || looks > tc.most {
					t.Fatalf("got %d looks after the unseal, want %d to %d\n%s", looks, tc.min, tc.most, calls)
				}
			})
		}
	}
}

// Between the start of the new Vault and its init, a reset waits for nobody:
// it asks the operator to be ready before it changes anything.
func TestRemoteAlphaResetDisposableVaultAsksForReadinessBeforeTheReset(t *testing.T) {
	t.Parallel()

	const phrase = "RESET DISPOSABLE REMOTE ALPHA VAULT\n"
	for name, tc := range map[string]struct {
		typed string
		// last is the end of what the run did.
		last func(h vaultResetHost) string
	}{
		"the operator leaves at the question": {phrase, func(vaultResetHost) string { return "" }},
		"the operator leaves after Enter": {phrase + "\n", func(h vaultResetHost) string {
			return h.checked("operator init -key-shares=1 -key-threshold=1") + vaultResetGuardOff
		}},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.typed = tc.typed
			output, ok, calls := h.run(t, nil, "--execute-reset", "--vault-cacert", h.ca)
			if last := tc.last(h); ok || !strings.HasSuffix(calls, last) || last == "" && calls != "" {
				t.Fatalf("got ok=%v and the commands\n%s\nwant %q at the end\n%s", ok, calls, last, output)
			}
		})
	}
}

// An address where another Vault answers would get the init, and later the
// unseal key. A reset finds that out before it changes anything when this host's
// Vault runs, and otherwise once it has made sure that Vault is stopped. It moves
// nothing.
func TestRemoteAlphaResetDisposableVaultRefusesTheAddressOfAnotherVault(t *testing.T) {
	t.Parallel()

	const (
		stays = "[ERROR] another Vault answers at " + vaultResetAddr + " while vault.service is stopped; nothing was moved and vault.service stays stopped; give the address of this host's Vault with --vault-addr https://<host>:<port>\n"
		// All that a reset says that has not begun.
		notThisHosts = "[ERROR] the Vault that answers at " + vaultResetAddr + " is not vault.service of this host; give the address of this host's Vault with --vault-addr https://<host>:<port>\n"
		noLook       = "sudo: 3 incorrect password attempts\n[ERROR] could not find out whether the Vault that answers at " + vaultResetAddr + " is vault.service of this host; run this helper again\n"
		stopped      = "[ERROR] vault.service has stopped again; run this helper again\n"
	)
	for name, tc := range map[string]struct {
		activeState, mark, refusal string
		calls                      func(h vaultResetHost) string
	}{
		"active":             {"active", ".other", notThisHosts, func(h vaultResetHost) string { return h.status() + vaultResetWhose }},
		"sudo is refused":    {"active", ".no-sudo", noLook, func(h vaultResetHost) string { return h.status() + vaultResetWhose }},
		"it stops meanwhile": {"active", ".stops", stopped, func(h vaultResetHost) string { return h.status() + vaultResetWhose }},
		"inactive":           {"inactive", ".other", stays, func(h vaultResetHost) string { return "systemctl stop vault.service\n" + h.status() }},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.mark(t, tc.mark, "")
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=" + tc.activeState}, "--execute-reset", "--vault-cacert", h.ca)
			if want := tc.calls(h); ok || calls != want {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s", ok, calls, want, output)
			}
			if !strings.HasSuffix(output, tc.refusal) || tc.activeState == "active" && output != tc.refusal {
				t.Fatalf("got\n%s\nwant %q at the end", output, tc.refusal)
			}
		})
	}
}

// --unseal-only does not initialize a Vault. It says that others can, and
// does not leave such a Vault running when it was the one who started it.
func TestRemoteAlphaResetDisposableVaultUnsealOnlyRefusesAVaultThatIsNotInitialized(t *testing.T) {
	t.Parallel()

	const (
		refusal = "[ERROR] Vault is not initialized, and anyone who reaches it can initialize it; run --execute-reset, or stop Vault with: sudo systemctl stop vault.service\n"
		stopped = "[WARN] Stopping vault.service again: it may not be initialized, and then anyone who reaches it can initialize it\n[ERROR] vault.service was stopped again\n"
	)
	for name, tc := range map[string]struct {
		activeState, mark, before, after, output string
	}{
		"it runs already":            {"active", ".moved", "", "", refusal},
		"this run started it":        {"inactive", ".moved", vaultResetStart, vaultResetStop + vaultResetGuardOff, refusal + stopped},
		"it does not say what it is": {"active", ".mute", "", "", refusal},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.mark(t, tc.mark, "")
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=" + tc.activeState}, "--unseal-only", "--vault-cacert", h.ca)
			if want := tc.before + h.status() + vaultResetWhose + h.checked("status -format=json") + tc.after; ok || calls != want || !strings.HasSuffix(output, tc.output) {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s\nwant %q at the end", ok, calls, want, output, tc.output)
			}
		})
	}
}

// Without systemd-run there is no guard, so nothing is changed.
func TestRemoteAlphaResetDisposableVaultNeedsSystemdRun(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"--unseal-only", "--execute-reset"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			output, ok, calls := h.run(t, []string{"MISSING=systemd-run"}, mode, "--vault-cacert", h.ca)
			if ok || calls != "" || output != "[ERROR] systemd-run is required\n" {
				t.Fatalf("got ok=%v and the commands\n%s\n%s", ok, calls, output)
			}
		})
	}
}

// Another Vault whose certificate comes from the same CA passes the
// certificate check. --unseal-only gives it no key, and does not take its
// answer for that of this host's Vault.
func TestRemoteAlphaResetDisposableVaultUnsealOnlyRefusesTheAddressOfAnotherVault(t *testing.T) {
	t.Parallel()

	const (
		refusal = "[ERROR] the Vault that answers at " + vaultResetAddr + " is not vault.service of this host; give the address of this host's Vault with --vault-addr https://<host>:<port>\n"
		noLook  = "[ERROR] could not find out whether the Vault that answers at " + vaultResetAddr + " is vault.service of this host; run this helper again\n"
		stopped = "[ERROR] vault.service has stopped again; run this helper again\n"
	)
	for name, tc := range map[string]struct{ activeState, mark, before, after, refusal string }{
		"active":                        {"active", ".other", "", "", refusal},
		"inactive":                      {"inactive", ".other", vaultResetStart, vaultResetStop + vaultResetGuardOff, refusal},
		"it was this host's, and stops": {"active", ".stops", "", "", stopped},
		"sudo is refused":               {"active", ".no-sudo", "", "", noLook},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			h := newVaultResetHost(t)
			h.mark(t, tc.mark, "")
			output, ok, calls := h.run(t, []string{"ACTIVE_STATE=" + tc.activeState}, "--unseal-only", "--vault-cacert", h.ca)
			if want := tc.before + h.status() + vaultResetWhose + tc.after; ok || calls != want || strings.Count(output, "[ERROR]") != 1+strings.Count(tc.after, vaultResetStop) || !strings.Contains(output, tc.refusal) {
				t.Fatalf("got ok=%v and the commands\n%s\nwant\n%s\n%s\nwant %q", ok, calls, want, output, tc.refusal)
			}
		})
	}
}

// The helper takes an address for this host's Vault only when the process of
// the Vault unit holds the other end of a connection there.
func TestRemoteAlphaResetDisposableVaultKnowsItsOwnVault(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "linux" {
		t.Skip("reads /proc; the box is Linux")
	}
	// The rows wait for their turn among the other tests, for minutes in a full
	// run. So the other process ends with the test, not at a time of its own:
	// nobody can look into a process that has ended.
	other := exec.Command("cat")
	other.Dir = t.TempDir()
	if _, err := other.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	// A row with a table gives the helper this one in place of the kernel's
	// table of IPv6 connections, and an empty one in place of the other. Then
	// the test needs no IPv6. The kernel writes ::ffff:127.0.0.1 like this.
	const mapped, elsewhere, loopback6 = "0000000000000000FFFF00000100007F", "0000000000000000FFFF00000200007F", "00000000000000000000000001000000"
	line := func(address string, vaultPort, callerPort int, socket string) string {
		return fmt.Sprintf("  sl\n   0: %s:%04X %s:%04X 01 0:0 00:0 0 0 0 %s 1\n", address, vaultPort, mapped, callerPort, socket)
	}
	// The kernel shows a connection without a socket like this, in this state.
	noSocket := func(state string) func(vaultPort, callerPort int, socket string) string {
		return func(vaultPort, callerPort int, _ string) string {
			return strings.Replace(line(mapped, vaultPort, callerPort, "0"), " 01 ", " "+state+" ", 1)
		}
	}
	const untaken = "[ERROR] no process has taken the connection within 5 seconds\n"
	for name, tc := range map[string]struct {
		network, listen, host string
		pid                   int
		table                 func(vaultPort, callerPort int, socket string) string
		// late says that Vault takes the connection only after a while, busy that
		// nobody ever does, and ipv6 that the connection goes to ::1 for the helper.
		// failed says that the helper cannot tell, and so doesn't say that it is
		// another Vault, and says what the helper gives as the reason.
		late, busy, ipv6, want, failed bool
		says                           string
	}{
		"IPv4":                               {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(), want: true},
		"a listener for every address":       {network: "tcp", listen: ":0", host: "127.0.0.1", pid: os.Getpid(), want: true},
		"a name":                             {network: "tcp", listen: ":0", host: "localhost", pid: os.Getpid(), want: true},
		"IPv6":                               {network: "tcp6", listen: "[::1]:0", host: "[::1]", pid: os.Getpid(), want: true},
		"a slow Vault":                       {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(), late: true, want: true},
		"another process":                    {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: other.Process.Pid},
		"a unit that does not run":           {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", failed: true},
		"nobody listens":                     {host: "127.0.0.1", pid: os.Getpid(), failed: true},
		"a busy Vault":                       {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(), busy: true, failed: true, says: untaken},
		"a connection that nobody has taken": {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(), failed: true, says: untaken, table: noSocket("01")},
		"a connection that waits for room":   {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(), failed: true, says: untaken, table: noSocket("03")},
		"a connection that was closed again": {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(), table: noSocket("05")},
		"an IPv4 address in the table of IPv6": {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(), want: true,
			table: func(vaultPort, callerPort int, socket string) string {
				return line(mapped, vaultPort, callerPort, socket)
			}},
		"an IPv6 address": {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(), ipv6: true, want: true,
			table: func(vaultPort, callerPort int, socket string) string {
				return line(loopback6, vaultPort, callerPort, socket)
			}},
		"another address of the process": {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(),
			table: func(vaultPort, callerPort int, socket string) string {
				return line(elsewhere, vaultPort, callerPort, socket)
			}},
		"another port of the process": {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(),
			table: func(vaultPort, callerPort int, socket string) string {
				return line(mapped, vaultPort+1, callerPort, socket)
			}},
		"another connection of the process": {network: "tcp4", listen: "127.0.0.1:0", host: "127.0.0.1", pid: os.Getpid(),
			table: func(vaultPort, callerPort int, socket string) string {
				return line(mapped, vaultPort, callerPort+1, socket)
			}},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			port := 1
			empty, table := filepath.Join(t.TempDir(), "tcp"), filepath.Join(t.TempDir(), "tcp6")
			for _, path := range []string{empty, table} {
				if err := os.WriteFile(path, []byte("  sl\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.network != "" {
				listener, err := net.Listen(tc.network, tc.listen)
				if err != nil {
					if tc.network == "tcp6" {
						t.Skipf("no IPv6 loopback here: %v", err)
					}
					t.Fatal(err)
				}
				port = listener.Addr().(*net.TCPAddr).Port
				done := make(chan error, 1)
				t.Cleanup(func() {
					_ = listener.Close()
					if err := <-done; err != nil {
						t.Error(err)
					}
				})
				go func() {
					if tc.busy {
						done <- nil
						return
					}
					if tc.late {
						time.Sleep(time.Second)
					}
					connection, err := listener.Accept()
					if err != nil {
						done <- nil
						return
					}
					defer connection.Close()
					err = nil
					if tc.table != nil {
						var socket string
						if socket, err = socketOf(connection.(*net.TCPConn)); err == nil {
							err = writeFileAtOnce(table, tc.table(port, connection.RemoteAddr().(*net.TCPAddr).Port, socket))
						}
					}
					// Until the helper hangs up.
					_, _ = io.Copy(io.Discard, connection)
					done <- err
				}()
			}
			tables := "cat"
			if tc.table != nil {
				tables = fmt.Sprintf(`sed 's#"/proc/net/tcp"#"%s"#; s#"/proc/net/tcp6"#"%s"#'`, empty, table)
			}
			if tc.ipv6 {
				tables += ` | sed 's#(connection.getsockname(), connection.getpeername())#[("::1", name[1]) for name in &]#'`
			}
			script := fmt.Sprintf("source %q\nsudo() { %s | \"$@\"; }\nsystemctl_property() { [[ $1 == MainPID ]] && echo %d; }\nVAULT_ADDR=https://%s:%d\nvault_is_this_hosts",
				filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh"), tables, tc.pid, tc.host, port)
			cmd := exec.Command("/bin/bash", "-c", script)
			cmd.Dir = t.TempDir()
			output, err := cmd.CombinedOutput()
			status := 3
			if tc.want {
				status = 0
			} else if tc.failed {
				status = 1
			}
			if got := cmd.ProcessState.ExitCode(); got != status || tc.says != "" && string(output) != tc.says {
				t.Fatalf("got the exit status %d (%v), want %d\n%s\nwant %q", got, err, status, output, tc.says)
			}
			ip := tc.host
			if tc.ipv6 {
				ip = "[::1]"
			}
			if ip == "localhost" {
				// The machine decides which of its two addresses comes first.
				ip = "127.0.0.1"
				if strings.HasPrefix(string(output), "https://[::1]:") {
					ip = "[::1]"
				}
			}
			if want := fmt.Sprintf("https://%s:%d %s\n", ip, port, strings.Trim(tc.host, "[]")); tc.want && string(output) != want {
				t.Fatalf("got the address %q, want %q", output, want)
			}
		})
	}
}

// socketOf is the number that the kernel gives this connection's socket.
func socketOf(connection *net.TCPConn) (string, error) {
	file, err := connection.File()
	if err != nil {
		return "", err
	}
	defer file.Close()
	name, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", file.Fd()))
	return strings.TrimSuffix(strings.TrimPrefix(name, "socket:["), "]"), err
}

// writeFileAtOnce replaces a file that another process reads all the time.
func writeFileAtOnce(path, text string) error {
	if err := os.WriteFile(path+".new", []byte(text), 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

func TestRemoteAlphaResetDisposableVaultDocsNameTheCertificateRule(t *testing.T) {
	t.Parallel()

	section := compactDocSection(t, mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), "### Disposable Vault reset/rebootstrap helper", "### Remote Vault evidence")
	assertContainsAll(t, "reset helper docs section", section,
		"run the Vault CLI only against an `https://` address and with a CA file that the operator can read, so that Vault's certificate is always checked before the CLI sends anything.",
		"The CA file is the one named by `--vault-cacert`, else by `VAULT_CACERT`, else by `tls_client_ca_file` or `tls_ca_file` in Vault's config.",
		"Without such an address or file, `--execute-reset` and `--unseal-only` refuse before they change anything, and `--dry-run` says so and does not ask Vault for its status",
		"give the Vault CLI only `PATH`, `TERM`, that address, that CA file and the operator's `VAULT_CLIENT_CERT` and `VAULT_CLIENT_KEY`, and a home folder that does not exist.",
		"No other setting of the operator reaches the CLI: no other `VAULT_*` variable, no proxy, no `~/.vault`, no saved token and no saved HCP session. Once the helper has found this host's Vault at an IP address, the CLI gets that address, and the name in `VAULT_TLS_SERVER_NAME` to check the certificate with, because a name can have more addresses",
		"when Vault runs, ask it for its status before the confirmation of `--execute-reset`, and refuse when no answer comes with that address and CA file, or when another Vault than this host's gives it.",
		"When another Vault still answers there once the service has stopped, move nothing and leave the service stopped",
		"Ask the operator to be ready for the new key and token before the stop, and ask nothing between the start and the init, because anyone who reaches a Vault that is not initialized can initialize it. Only `sudo` may still ask for a password there, on a host where it does so every time",
		"stop the new Vault again when the reset ends before that init has succeeded, whatever ends it. A helper that was killed or suspended cannot do that, nor one that lost its connection where `sudo` needs a password. So before the start, in the same `sudo`, the helper gives systemd a small service that waits 180 seconds and then stops Vault, and takes it back after the init. It is no timer, because systemd counts the time of one set with `--on-active` from zero again when it reloads. A restart of the service, as after an update of a library, does not begin the 180 seconds again, and systemd starts it again when it was killed. `systemctl isolate` leaves it alone. It asks again when the stop fails, as it does while systemd re-executes itself, until systemd says that Vault does not run. When a process of Vault is still there after that, it suspends the process, which then answers nobody. When the unit is gone at the end of the 180 seconds, it ends too, and does not stop a Vault that is installed after them. One that is installed under that name before their end is stopped. Each Vault unit has its own service, for example `remote-alpha-vault-reset-guard-vault.service`. Without it the helper does not start Vault",
		"ask systemd for its own name of the Vault unit, before anything changes, and use only that name from then on, also for that service: an alias can be removed, or name another unit, in the 180 seconds. Refuse without an answer, when given a pattern in place of a name, and unless systemd has loaded the unit: its name may be mistyped, or it is masked or has a broken file. Ask again right before the data is moved and right before Vault is started, and go no further when that name has become an alias",
		"find Vault by that name only. So when a unit file has changed, run `sudo systemctl daemon-reload` before the helper. While the helper runs and in the 180 seconds do not rename or replace the unit's file, do not enable the unit, and give it no other name in another way. systemd may then lose Vault: it says that Vault does not run, but the process runs on. The helper and that service find the process in the control group of the unit (version 2 of the control groups) and suspend it, and a helper that still runs says so. Another unit that has got the name may be stopped too. A Vault that somebody starts again after the stop is not stopped again",
		"When the unit was renamed, replaced or enabled before the 180 seconds were over, systemd may say that Vault does not run while its process is still there. `ps -o pid,stat,args -C vault` shows it, with a `T` when it is suspended. Do not kill it, and do not let it go on: systemd 255 can end with it. Run `sudo systemctl disable <unit>`, also with a new name of the unit, and then restart the host, which ends the process in order. Without that command an enabled Vault starts again with the host, and is open to anyone who reaches it when it was not initialized. Then run the helper again, and enable the unit again when Vault is initialized.",
		"stop the Vault systemd service before moving storage, and then move nothing unless systemd still has the unit loaded. While Vault runs, systemd may not have noticed that the unit's file was removed, masked or broken, and could not start Vault again",
		"do the same when `--unseal-only` starts Vault, until Vault has said that it is initialized. Then take back that service also when an earlier run has left it",
		"let one `--execute-reset` or `--unseal-only` at a time run on the host, and refuse while another one has not ended, also when that one waits for the operator, is suspended or has lost its connection: it could stop Vault later, or take back what stops the new Vault of the other. A run locks the folder `/run/systemd/system` from its beginning to its end. Every account on the host can lock it and so keep the helper out; `sudo fuser -v /run/systemd/system` shows the process",
		"never end well while systemd still stops Vault, or has stopped it: say so after the init, before the operator stores the key, and again as the last thing, before asking for the key",
		"verify the post-unseal state reports `sealed=false`, and look again for 60 seconds while Vault is too busy to answer",
		"run the init and ask for the unseal key only when the process of this host's Vault unit holds the other end of a connection to the address, because another Vault's certificate can come from the same CA. Look right before the unseal and right after it whether that Vault has run ever since. Do not ask for the key when it has not, and when it ends while the Vault CLI asks for the key, say that another process may have the key - pause so the operator",
		"After an `--execute-reset` that ended before the init, run it again without delay, or keep Vault stopped with `sudo systemctl disable --now <unit>`. Give it the name that the helper shows as \"Vault unit\", not an alias: the command can remove an alias without stopping Vault. The stopped Vault starts again with the host when its service is enabled, and with another unit that wants it.",
		"After an `--unseal-only` that ended early, systemd may stop Vault within 180 seconds. Run `--unseal-only` again, which prevents that, unless it refuses the unit, as when the unit was masked meanwhile: then repair the unit first. The `sudo vault operator unseal` below does not prevent it.",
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
