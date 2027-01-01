package scripts_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// mustResetVaultRulesTempDir is a temporary directory whose path has no symbolic
// link in it, so the reset helper's descriptor walk judges only the test's
// fixture.
func mustResetVaultRulesTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	return dir
}

func mustResetVaultRulesRealPython(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("find python3: %v", err)
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// buildResetVaultRulesEnv returns an environment for the helper with the ambient
// Vault, Remote Alpha and test variables removed, then the given entries.
func buildResetVaultRulesEnv(t *testing.T, fakeBin string, extra ...string) []string {
	t.Helper()
	values := map[string]string{}
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(key, "VAULT_") || strings.HasPrefix(key, "REMOTE_ALPHA_") || strings.HasPrefix(key, "RESET_RULES_") {
			continue
		}
		if key == "SUDO_UID" {
			continue
		}
		values[key] = value
	}
	originalPath := values["PATH"]
	values["PATH"] = fakeBin + string(os.PathListSeparator) + originalPath
	for _, entry := range extra {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	if _, ok := values["HOME"]; !ok {
		values["HOME"] = t.TempDir()
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	env := make([]string, 0, len(keys))
	for _, key := range keys {
		env = append(env, key+"="+values[key])
	}
	return env
}

func resetVaultRulesShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func resetVaultRulesFakeBin(env []string) string {
	path := ""
	for _, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			path = strings.TrimPrefix(entry, "PATH=")
		}
	}
	for _, dir := range filepath.SplitList(path) {
		data, err := os.ReadFile(filepath.Join(dir, "vault"))
		if err == nil && strings.Contains(string(data), "# reset-vault-rules-standin") {
			return dir
		}
	}
	return ""
}

func writeResetVaultRulesVaultSettings(t *testing.T, env []string) {
	t.Helper()
	fakeBin := resetVaultRulesFakeBin(env)
	if fakeBin == "" {
		return
	}
	var settings strings.Builder
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if key != "RESET_RULES_CALLS" && !strings.HasPrefix(key, "RESET_RULES_VAULT_") {
			continue
		}
		settings.WriteString(key)
		settings.WriteString("=")
		settings.WriteString(resetVaultRulesShellQuote(value))
		settings.WriteString("\n")
	}
	path := filepath.Join(fakeBin, "vault.settings")
	if err := os.WriteFile(path, []byte(settings.String()), 0o600); err != nil {
		t.Fatalf("write vault stand-in settings: %v", err)
	}
}

// resetVaultRulesSystemctl is the program of the stand-ins for systemctl. Until
// a start or a stop, the Vault unit is in the state that
// RESET_RULES_SYSTEMCTL_ActiveState says. The file vault-guard is there while the
// helper's guard runs, the service that stops a new Vault after a while.
func resetVaultRulesSystemctl(fakeBin string) string {
	program := `printf 'systemctl %s\n' "$*" >> "${RESET_RULES_CALLS:-/dev/null}"
if [ -n "${RESET_RULES_SYSTEMCTL_FAIL-}" ]; then
    exit 1
fi
case "$*" in
    "show remote-alpha-vault-reset-guard-"*)
        if [ -e __GUARD__ ]; then echo active; else echo inactive; fi ;;
    show*" --property=ActiveState "*)
        if [ -e __STARTED__ ]; then
            echo active
        elif [ -e __STOPPED__ ]; then
            echo inactive
        else
            printf '%s\n' "${RESET_RULES_SYSTEMCTL_ActiveState-}"
        fi ;;
    show*)
        property=""
        for arg in "$@"; do
            case "$arg" in
                --property=*) property="${arg#--property=}" ;;
            esac
        done
        printf '%s\n' "$(printenv "RESET_RULES_SYSTEMCTL_${property}" || true)" ;;
    "is-active "*" remote-alpha-vault-reset-guard-vault.service") [ -e __GUARD__ ] || exit 3 ;;
    "stop remote-alpha-vault-reset-guard-vault.service")
        [ -e __GUARD__ ] || exit 5
        rm -f __GUARD__ ;;
    start*) rm -f __STOPPED__; : > __STARTED__ ;;
    stop*) rm -f __STARTED__; : > __STOPPED__ ;;
esac
exit 0
`
	for name, file := range map[string]string{"__GUARD__": "vault-guard", "__STARTED__": "vault-service-started", "__STOPPED__": "vault-service-stopped"} {
		program = strings.ReplaceAll(program, name, resetVaultRulesShellQuote(filepath.Join(fakeBin, file)))
	}
	return program
}

// setupResetVaultRulesFakeBin writes portable stand-ins for the commands the
// reset helper runs. Every call appends to RESET_RULES_CALLS.
func setupResetVaultRulesFakeBin(t *testing.T) string {
	t.Helper()
	fakeBin := t.TempDir()
	settingsPath := resetVaultRulesShellQuote(filepath.Join(fakeBin, "vault.settings"))
	stoppedPath := resetVaultRulesShellQuote(filepath.Join(fakeBin, "vault-service-stopped"))
	otherPath := resetVaultRulesShellQuote(filepath.Join(fakeBin, "vault-other"))
	writeExecutable(t, fakeBin, "find", "#!/bin/sh\nexit 0\n")
	writeExecutable(t, fakeBin, "sleep", `#!/bin/sh
printf 'sleep %s\n' "$*" >> "$RESET_RULES_CALLS"
exit 0
`)
	writeExecutable(t, fakeBin, "systemctl", "#!/bin/sh\n"+resetVaultRulesSystemctl(fakeBin))
	writeExecutable(t, fakeBin, "systemd-run", strings.ReplaceAll(`#!/bin/sh
# The tests in remote_alpha_reset_disposable_vault_certificate_test.go hold the whole command.
call="systemd-run $*"
printf '%s\n' "${call%% sh -c *}" >> "$RESET_RULES_CALLS"
: > __GUARD__
`, "__GUARD__", resetVaultRulesShellQuote(filepath.Join(fakeBin, "vault-guard"))))
	if err := os.WriteFile(filepath.Join(fakeBin, "uptime"), []byte("1000.99 5000.00\n"), 0o600); err != nil {
		t.Fatalf("write uptime: %v", err)
	}
	writeExecutable(t, fakeBin, "pgrep", `#!/bin/sh
printf 'pgrep %s\n' "$*" >> "$RESET_RULES_CALLS"
if [ -n "${RESET_RULES_PGREP_FINDS-}" ]; then
    exit 0
fi
exit 1
`)
	vaultScript := `#!/bin/sh
# reset-vault-rules-standin
. __SETTINGS__ 2>/dev/null || true
RESET_RULES_CALLS="${RESET_RULES_CALLS:-/dev/null}"
printf 'vault %s\n' "$*" >> "$RESET_RULES_CALLS"
printf 'vault-env addr=%s\n' "${VAULT_ADDR-<unset>}" >> "$RESET_RULES_CALLS"
printf 'vault-env cacert=%s\n' "${VAULT_CACERT-<unset>}" >> "$RESET_RULES_CALLS"
printf 'vault-env skip=%s\n' "${VAULT_SKIP_VERIFY-<unset>}" >> "$RESET_RULES_CALLS"
printf 'vault-env token=%s\n' "${VAULT_TOKEN-<unset>}" >> "$RESET_RULES_CALLS"
if [ -e __STOPPED__ ] && [ ! -e __OTHER__ ]; then
    exit 1
fi
if [ "$1" = "status" ]; then
    count_file="${RESET_RULES_VAULT_STATUS_COUNT:-$RESET_RULES_CALLS.status-count}"
    count=0
    if [ -f "$count_file" ]; then
        count=$(cat "$count_file")
    fi
    count=$((count + 1))
    printf '%s' "$count" > "$count_file"
    key="RESET_RULES_VAULT_STATUS_${count}"
    eval "response=\${$key-}"
    if [ -z "$response" ]; then
        response="${RESET_RULES_VAULT_STATUS_DEFAULT-}"
    fi
    if [ -n "${RESET_RULES_VAULT_STATUS_STDERR-}" ]; then
        printf '%s\n' "$RESET_RULES_VAULT_STATUS_STDERR" >&2
    fi
    if [ "$response" = "__FAIL__" ]; then
        exit 2
    fi
    if [ "$response" = "__EMPTY__" ]; then
        exit 0
    fi
    printf '%s\n' "$response"
    exit 0
fi
if [ "$1" = "operator" ] && [ "$2" = "init" ]; then
    if [ -n "${RESET_RULES_VAULT_INIT_FAIL-}" ]; then
        exit 1
    fi
    printf '%s\n' "${RESET_RULES_VAULT_INIT_OUTPUT-}"
    exit 0
fi
if [ "$1" = "operator" ] && [ "$2" = "unseal" ]; then
    if [ -n "${RESET_RULES_VAULT_UNSEAL_FAIL-}" ]; then
        exit 1
    fi
    exit 0
fi
exit 0
`
	vaultScript = strings.ReplaceAll(vaultScript, "__SETTINGS__", settingsPath)
	vaultScript = strings.ReplaceAll(vaultScript, "__STOPPED__", stoppedPath)
	vaultScript = strings.ReplaceAll(vaultScript, "__OTHER__", otherPath)
	writeExecutable(t, fakeBin, "vault", vaultScript)
	writeExecutable(t, fakeBin, "sudo", `#!/bin/sh
printf 'sudo %s\n' "$*" >> "$RESET_RULES_CALLS"
if [ "$1" = "-n" ]; then
    shift
    if [ "$1" = "true" ]; then
        exit "${RESET_RULES_SUDO_N_TRUE_EXIT:-1}"
    fi
    if [ "$1" = "cat" ]; then
        shift
        if [ "$1" = "--" ]; then
            shift
        fi
        cat -- "$RESET_RULES_SHADOW_CONFIG"
        exit $?
    fi
    exec "$@"
fi
if [ "$1" = "cat" ]; then
    shift
    if [ "$1" = "--" ]; then
        shift
    fi
    cat -- "$RESET_RULES_SHADOW_CONFIG"
    exit $?
fi
if [ "$1" = "test" ]; then
    shift
    test "$@"
    exit $?
fi
exec "$@"
`)
	writeExecutable(t, fakeBin, "stat", `#!/bin/sh
if [ "$1" = "-c" ] && [ "$2" = "%U" ]; then
    shift 2
    if [ "$1" = "--" ]; then
        shift
    fi
    exec "$RESET_RULES_REAL_PYTHON3" -I -c 'import os
import pwd
import sys
print(pwd.getpwuid(os.lstat(sys.argv[1]).st_uid).pw_name)' "$1"
fi
exec /usr/bin/stat "$@"
`)
	writeExecutable(t, fakeBin, "date", `#!/bin/sh
printf 'date %s\n' "$*" >> "$RESET_RULES_CALLS"
if [ "$1" = "-u" ]; then
    printf '%s\n' "${RESET_RULES_DATE_UTC-20260102T030405Z}"
else
    printf '%s\n' "${RESET_RULES_DATE_LOCAL-20250102T030405L}"
fi
`)
	return fakeBin
}

func runResetVaultRulesCommand(t *testing.T, name string, args []string, dir string, env []string, stdin string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	writeResetVaultRulesVaultSettings(t, env)
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("command %s timed out", name)
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run %s: %v", name, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func buildResetVaultRulesShellFunctions(env []string) string {
	for _, entry := range env {
		if entry == "RESET_RULES_NO_SHELL_FUNCTIONS=1" {
			return ""
		}
	}
	fakeBin := resetVaultRulesFakeBin(env)
	functions := `find() {
    return 0
}
# The helper's clock: only sleep moves it. An unset SECONDS is an ordinary
# variable.
unset SECONDS
SECONDS=0
sleep() {
    printf 'sleep %s\n' "$*" >> "${RESET_RULES_CALLS:-/dev/null}"
    SECONDS=$((SECONDS + $1))
}
[[ "$VAULT_RUN_LOCK $VAULT_GUARD_CLOCK" == "/run/systemd/system /proc/uptime" ]] || exit 99
VAULT_RUN_LOCK=__FAKE_BIN__
VAULT_GUARD_CLOCK=__FAKE_BIN__/uptime
systemctl() (
__SYSTEMCTL__)
pgrep() {
    printf 'pgrep %s\n' "$*" >> "${RESET_RULES_CALLS:-/dev/null}"
    if [[ -n "${RESET_RULES_PGREP_FINDS-}" ]]; then
        return 0
    fi
    return 1
}
sudo() {
    # The program that sets the guard and starts Vault has many lines, and so has the
    # one that stops Vault, which it gets after the clock.
    if [[ "$1" = "bash" ]]; then
        printf 'sudo bash -c <program> %s\n' "${*:4:5}" >> "${RESET_RULES_CALLS:-/dev/null}"
        "$@"
        return $?
    fi
    printf 'sudo %s\n' "$*" >> "${RESET_RULES_CALLS:-/dev/null}"
    # The question whose Vault answers at an address: this host's.
    if [[ "$1" = "python3" && "$4" = https://* ]]; then
        local name="${4#https://}"
        printf 'https://192.0.2.7:8200 %s\n' "${name%:*}"
        return 0
    fi
    if [[ "$1" = "-n" ]]; then
        shift
        if [[ "$1" = "true" ]]; then
            return "${RESET_RULES_SUDO_N_TRUE_EXIT:-1}"
        fi
        if [[ "$1" = "cat" ]]; then
            shift
            if [[ "$1" = "--" ]]; then
                shift
            fi
            cat -- "${RESET_RULES_SHADOW_CONFIG}"
            return $?
        fi
        "$@"
        return $?
    fi
    if [[ "$1" = "cat" ]]; then
        shift
        if [[ "$1" = "--" ]]; then
            shift
        fi
        cat -- "${RESET_RULES_SHADOW_CONFIG}"
        return $?
    fi
    if [[ "$1" = "test" ]]; then
        shift
        test "$@"
        return $?
    fi
    "$@"
}
stat() {
    if [[ "$1" = "-c" && "$2" = "%U" ]]; then
        local target
        shift 2
        if [[ "$1" = "--" ]]; then
            shift
        fi
        target="$1"
        "${RESET_RULES_REAL_PYTHON3}" -I -c 'import os
import pwd
import sys
print(pwd.getpwuid(os.lstat(sys.argv[1]).st_uid).pw_name)' "$target"
        return $?
    fi
    /usr/bin/stat "$@"
}
date() {
    printf 'date %s\n' "$*" >> "${RESET_RULES_CALLS:-/dev/null}"
    if [[ "$1" = "-u" ]]; then
        printf '%s\n' "${RESET_RULES_DATE_UTC-20260102T030405Z}"
    else
        printf '%s\n' "${RESET_RULES_DATE_LOCAL-20250102T030405L}"
    fi
    return 0
}
`
	functions = strings.ReplaceAll(functions, "__FAKE_BIN__", resetVaultRulesShellQuote(fakeBin))
	return strings.ReplaceAll(functions, "__SYSTEMCTL__", resetVaultRulesSystemctl(fakeBin))
}

func runResetVaultRulesShell(t *testing.T, helper, program, stdin string, env []string) (string, string, int) {
	t.Helper()
	body := "source \"$1\"\n" + buildResetVaultRulesShellFunctions(env) + program
	return runResetVaultRulesCommand(t, "/bin/bash", []string{"-c", body, "reset-vault-rules", helper}, t.TempDir(), env, stdin)
}

func runResetVaultRulesMain(t *testing.T, helper string, args []string, overrides, stdin string, env []string) (string, string, int) {
	t.Helper()
	body := "helper=$1\nshift\nsource \"$helper\"\n" + buildResetVaultRulesShellFunctions(env) + overrides + "\nmain \"$@\""
	commandArgs := append([]string{"-c", body, "reset-vault-rules", helper}, args...)
	return runResetVaultRulesCommand(t, "/bin/bash", commandArgs, t.TempDir(), env, stdin)
}

func runResetVaultRulesScript(t *testing.T, script string, args []string, stdin string, env []string) (string, string, int) {
	t.Helper()
	commandArgs := append([]string{script}, args...)
	return runResetVaultRulesCommand(t, "/bin/bash", commandArgs, t.TempDir(), env, stdin)
}

func readResetVaultRulesCalls(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("read calls: %v", err)
	}
	return string(data)
}

func countResetVaultRulesLine(text, line string) int {
	count := 0
	for _, candidate := range strings.Split(text, "\n") {
		if candidate == line {
			count++
		}
	}
	return count
}

func writeResetVaultRulesConfig(t *testing.T, path, raftPath, address, caPath string) {
	t.Helper()
	content := fmt.Sprintf(`storage "raft" {
  path = %q
}

api_addr = %q

listener "tcp" {
  address = "0.0.0.0:8200"
  tls_disable = false
  tls_client_ca_file = %q
}
`, raftPath, address, caPath)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func readResetVaultRulesUserAndGroup(t *testing.T) (string, string) {
	t.Helper()
	current, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}
	group, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Fatalf("current group: %v", err)
	}
	if current.Username == "" || group.Name == "" {
		t.Fatalf("missing current user or group")
	}
	return current.Username, group.Name
}

func setupResetVaultRulesRaftFixture(t *testing.T) (base, raft, backup, oldPath string) {
	t.Helper()
	base = mustResetVaultRulesTempDir(t)
	parent := filepath.Join(base, "opt-vault")
	raft = filepath.Join(parent, "raft")
	backup = raft + ".remote-alpha-reset-backup-20260102T030405Z"
	if err := os.MkdirAll(raft, 0o700); err != nil {
		t.Fatalf("mkdir raft: %v", err)
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatalf("chmod parent: %v", err)
	}
	oldPath = filepath.Join(raft, "raft.db")
	if err := os.WriteFile(oldPath, []byte("old raft bytes\n"), 0o600); err != nil {
		t.Fatalf("write old raft file: %v", err)
	}
	return base, raft, backup, oldPath
}

func TestResetVaultRulesDefaults(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	fakeBin := setupResetVaultRulesFakeBin(t)
	base := mustResetVaultRulesTempDir(t)
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	env := buildResetVaultRulesEnv(t, fakeBin, "HOME="+home, "RESET_RULES_CALLS="+filepath.Join(base, "calls"))
	program := `printf 'MODE=%s\n' "$MODE"
printf 'POST=%s\n' "$POST_UNSEAL_CHECK"
printf 'DEFAULT_SERVICE=%s\n' "$DEFAULT_SERVICE_NAME"
printf 'SUMMARY=%s\n' "$VAULT_WORKLOAD_AUTH_SUMMARY_PATH"
printf 'HEALTH=%s\n' "$REMOTE_HEALTH_CHECK_PATH"`
	stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
	if code != 0 {
		t.Fatalf("sourcing helper failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	want := "MODE=dry-run\n" +
		"POST=false\n" +
		"DEFAULT_SERVICE=vault\n" +
		"SUMMARY=/var/tmp/execution-substrate-remote-alpha/vault-workload-auth-summary.json\n" +
		"HEALTH=" + filepath.Join(home, "es-service-bringup-check", "10_health_check.sh") + "\n"
	if stdout != want {
		t.Fatalf("defaults = %q, want %q", stdout, want)
	}
}

func TestResetVaultRulesDryRunReadOnlyAndReportsState(t *testing.T) {
	t.Parallel()
	scripts := resetHelperCheckout(t)
	helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	raft := filepath.Join(base, "opt-vault", "raft")
	if err := os.MkdirAll(raft, 0o700); err != nil {
		t.Fatalf("mkdir raft: %v", err)
	}
	oldFile := filepath.Join(raft, "raft.db")
	if err := os.WriteFile(oldFile, []byte("old bytes\n"), 0o600); err != nil {
		t.Fatalf("write old file: %v", err)
	}
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, []byte("ca bytes\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	config := filepath.Join(base, "vault.hcl")
	writeResetVaultRulesConfig(t, config, raft, "https://config-vault.test:8200", ca)
	home := filepath.Join(base, "home")
	healthDir := filepath.Join(home, "es-service-bringup-check")
	if err := os.MkdirAll(healthDir, 0o755); err != nil {
		t.Fatalf("mkdir health dir: %v", err)
	}
	health := filepath.Join(healthDir, "10_health_check.sh")
	if err := os.WriteFile(health, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write health: %v", err)
	}
	calls := filepath.Join(base, "calls")
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+home,
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"RESET_RULES_SYSTEMCTL_ActiveState=active",
		"RESET_RULES_SYSTEMCTL_FragmentPath=/etc/systemd/system/vault.service",
		"RESET_RULES_SYSTEMCTL_DropInPaths=/etc/systemd/system/vault.service.d/drop.conf",
		"RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config "+config,
		"RESET_RULES_SYSTEMCTL_User=vault-user",
		"RESET_RULES_SYSTEMCTL_Group=vault-group",
		`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false}`,
	)
	program := `VAULT_CONFIG_PATH=` + strconv.Quote(config) + `
main --dry-run`
	stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
	if code != 0 {
		t.Fatalf("dry-run failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Mode: dry-run",
		"Vault unit: vault.service",
		"Vault service state: active",
		"Vault service user/group: vault-user:vault-group",
		"Vault unit path: /etc/systemd/system/vault.service",
		"Vault drop-ins: /etc/systemd/system/vault.service.d/drop.conf",
		"Vault config path: " + config,
		"Vault raft path detected: " + raft,
		"Vault CLI address: https://config-vault.test:8200",
		"Vault CLI CA path: " + ca,
		"Vault initialized=true sealed=false",
		"Workload-auth checker: " + filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh"),
		"Health-check path present: " + health,
		"Dry-run complete; no host mutation was performed.",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, stdout)
		}
	}
	log := readResetVaultRulesCalls(t, calls)
	for _, forbidden := range []string{"systemctl stop", "systemctl start", "systemctl restart", "pgrep ", "vault operator", "date ", "sudo cat", "sudo python3"} {
		if strings.Contains(log, forbidden) {
			t.Fatalf("dry-run called %q:\n%s", forbidden, log)
		}
	}
	if got := mustRead(t, oldFile); got != "old bytes\n" {
		t.Fatalf("dry-run changed raft data: %q", got)
	}
	if _, err := os.Lstat(raft + ".remote-alpha-reset-backup-20260102T030405Z"); !os.IsNotExist(err) {
		t.Fatalf("dry-run created a backup: %v", err)
	}
}

func TestResetVaultRulesEnvironmentOverrides(t *testing.T) {
	t.Parallel()
	scripts := resetHelperCheckout(t)
	other := resetHelperCheckout(t)
	helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	config := filepath.Join(base, "env-vault.hcl")
	raft := filepath.Join(base, "env-raft")
	ca := filepath.Join(base, "env-ca.pem")
	if err := os.WriteFile(ca, []byte("env ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	writeResetVaultRulesConfig(t, config, filepath.Join(base, "config-ignored"), "https://config-ignored:8200", filepath.Join(base, "ignored-ca"))
	otherChecker := filepath.Join(other, "remote_alpha_vault_workload_auth_check.sh")
	calls := filepath.Join(base, "calls")
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"REMOTE_ALPHA_VAULT_SERVICE_NAME=env-unit",
		"REMOTE_ALPHA_VAULT_CONFIG_PATH="+config,
		"VAULT_RAFT_PATH="+raft,
		"VAULT_ADDR=https://env-vault.test:8200",
		"VAULT_CACERT="+ca,
		"REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER="+otherChecker,
		"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
		"RESET_RULES_SYSTEMCTL_FragmentPath=/etc/systemd/system/env-unit.service",
		"RESET_RULES_SYSTEMCTL_DropInPaths=",
		"RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config "+config,
		"RESET_RULES_SYSTEMCTL_User=env-user",
		"RESET_RULES_SYSTEMCTL_Group=env-group",
		`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false}`,
	)
	stdout, stderr, code := runResetVaultRulesMain(t, helper, []string{"--dry-run"}, "", "", env)
	if code != 0 {
		t.Fatalf("dry-run failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Vault unit: env-unit.service",
		"Vault config path: " + config,
		"Vault raft path detected: " + raft,
		"Vault CLI address: https://env-vault.test:8200",
		"Vault CLI CA path: " + ca,
		"Workload-auth checker: " + otherChecker,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dry-run with environment overrides missing %q:\n%s", want, stdout)
		}
	}
	log := readResetVaultRulesCalls(t, calls)
	if !strings.Contains(log, "systemctl show env-unit.service") {
		t.Fatalf("dry-run did not use service override:\n%s", log)
	}
	if strings.Contains(log, "--property=ExecStart") {
		t.Fatalf("dry-run read ExecStart although config path was given:\n%s", log)
	}
	if !strings.Contains(log, "vault-env addr=https://env-vault.test:8200") || !strings.Contains(log, "vault-env cacert="+ca) {
		t.Fatalf("Vault CLI did not receive the overridden address and CA:\n%s", log)
	}
	if !strings.Contains(log, "vault-env skip=<unset>") || !strings.Contains(log, "vault-env token=<unset>") {
		t.Fatalf("Vault CLI kept skip-verify or token:\n%s", log)
	}
}

func TestResetVaultRulesCLIFlags(t *testing.T) {
	t.Parallel()
	scripts := resetHelperCheckout(t)
	other := resetHelperCheckout(t)
	helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	config := filepath.Join(base, "flag-vault.hcl")
	ca := filepath.Join(base, "flag-ca.pem")
	if err := os.WriteFile(ca, []byte("flag ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	writeResetVaultRulesConfig(t, config, filepath.Join(base, "config-ignored"), "https://config-ignored:8200", filepath.Join(base, "ignored-ca"))
	checker := filepath.Join(other, "remote_alpha_vault_workload_auth_check.sh")
	calls := filepath.Join(base, "calls")
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"RESET_RULES_SYSTEMCTL_ActiveState=active",
		"RESET_RULES_SYSTEMCTL_FragmentPath=/etc/systemd/system/flag-unit.service",
		"RESET_RULES_SYSTEMCTL_DropInPaths=",
		"RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config "+config,
		"RESET_RULES_SYSTEMCTL_User=flag-user",
		"RESET_RULES_SYSTEMCTL_Group=flag-group",
		`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false}`,
	)
	args := []string{
		"--dry-run",
		"--service-name", "flag-unit",
		"--vault-config-path", config,
		"--vault-raft-path", "/opt/flag-raft",
		"--vault-addr", "https://flag-vault.test:8200",
		"--vault-cacert", ca,
		"--workload-auth-checker", checker,
	}
	stdout, stderr, code := runResetVaultRulesMain(t, helper, args, "", "", env)
	if code != 0 {
		t.Fatalf("dry-run failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Vault unit: flag-unit.service",
		"Vault config path: " + config,
		"Vault raft path detected: /opt/flag-raft",
		"Vault CLI address: https://flag-vault.test:8200",
		"Vault CLI CA path: " + ca,
		"Workload-auth checker: " + checker,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dry-run with flags missing %q:\n%s", want, stdout)
		}
	}
	log := readResetVaultRulesCalls(t, calls)
	if strings.Contains(log, "--property=ExecStart") {
		t.Fatalf("dry-run read ExecStart although --vault-config-path was given:\n%s", log)
	}
	if !strings.Contains(log, "systemctl show flag-unit.service") {
		t.Fatalf("dry-run did not use --service-name:\n%s", log)
	}
	if !strings.Contains(log, "vault-env addr=https://flag-vault.test:8200") || !strings.Contains(log, "vault-env cacert="+ca) {
		t.Fatalf("Vault CLI did not receive --vault-addr and --vault-cacert:\n%s", log)
	}
}

func TestResetVaultRulesDryRunDoesNotUseInteractiveSudo(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	missingConfig := filepath.Join(base, "missing.hcl")
	calls := filepath.Join(base, "calls")
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"RESET_RULES_SUDO_N_TRUE_EXIT=1",
		"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
	)
	args := []string{"--dry-run", "--vault-config-path", missingConfig}
	stdout, stderr, code := runResetVaultRulesMain(t, helper, args, "", "", env)
	if code != 0 {
		t.Fatalf("dry-run failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "config-detected without interactive sudo") {
		t.Fatalf("dry-run did not explain that config was not read interactively:\n%s", stderr)
	}
	log := readResetVaultRulesCalls(t, calls)
	if !strings.Contains(log, "sudo -n true") {
		t.Fatalf("dry-run did not try noninteractive sudo:\n%s", log)
	}
	if strings.Contains(log, "sudo cat --") {
		t.Fatalf("dry-run used interactive sudo cat:\n%s", log)
	}
}

func TestResetVaultRulesDryRunUsesNoninteractiveSudoCat(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	raft := filepath.Join(base, "sudo-raft")
	shadow := filepath.Join(base, "shadow.hcl")
	writeResetVaultRulesConfig(t, shadow, raft, "https://sudo-vault.test:8200", filepath.Join(base, "ca.pem"))
	missingConfig := filepath.Join(base, "missing.hcl")
	calls := filepath.Join(base, "calls")
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"RESET_RULES_SUDO_N_TRUE_EXIT=0",
		"RESET_RULES_SHADOW_CONFIG="+shadow,
		"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
		`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false}`,
	)
	args := []string{"--dry-run", "--vault-config-path", missingConfig}
	stdout, stderr, code := runResetVaultRulesMain(t, helper, args, "", "", env)
	if code != 0 {
		t.Fatalf("dry-run failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Vault raft path detected: " + raft,
		"Vault CLI address: https://sudo-vault.test:8200",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dry-run with noninteractive sudo missing %q:\n%s", want, stdout)
		}
	}
	log := readResetVaultRulesCalls(t, calls)
	if !strings.Contains(log, "sudo -n cat -- "+missingConfig) {
		t.Fatalf("dry-run did not read config with sudo -n cat:\n%s", log)
	}
	if strings.Contains(log, "sudo cat --") {
		t.Fatalf("dry-run used plain sudo cat:\n%s", log)
	}
}

func TestResetVaultRulesUnitAndConfigDiscovery(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	caFile := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(caFile, []byte("ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	config := filepath.Join(base, "vault.hcl")
	raft := filepath.Join(base, "raft")
	if err := os.MkdirAll(raft, 0o700); err != nil {
		t.Fatalf("mkdir raft: %v", err)
	}
	writeResetVaultRulesConfig(t, config, raft, "https://api-config.test:8200", caFile)
	summaryDir := filepath.Join(base, "summary")
	if err := os.MkdirAll(summaryDir, 0o755); err != nil {
		t.Fatalf("mkdir summary: %v", err)
	}
	summaryFile := filepath.Join(summaryDir, "vault-workload-auth-summary.json")
	summaryContent := `{"vault":{"address":"https://summary-vault.test:8200"}}`
	if err := os.WriteFile(summaryFile, []byte(summaryContent), 0o600); err != nil {
		t.Fatalf("write summary: %v", err)
	}
	cases := []struct {
		name, program, want string
		env                 []string
	}{
		{name: "unit adds service suffix", program: "unit_name\nprintf '\\n'", want: "vault.service\n"},
		{name: "unit keeps service suffix", program: "SERVICE_NAME=custom.service\nunit_name\nprintf '\\n'", want: "custom.service\n"},
		{
			name:    "service user and group",
			program: "service_user_group\nprintf '\\n'",
			env: []string{
				"RESET_RULES_SYSTEMCTL_User=alice",
				"RESET_RULES_SYSTEMCTL_Group=staff",
			},
			want: "alice:staff\n",
		},
		{
			name:    "empty service identity defaults to root",
			program: "service_user_group\nprintf '\\n'",
			env: []string{
				"RESET_RULES_SYSTEMCTL_User=",
				"RESET_RULES_SYSTEMCTL_Group=",
			},
			want: "root:root\n",
		},
		{
			name:    "missing group defaults to user",
			program: "service_user_group\nprintf '\\n'",
			env: []string{
				"RESET_RULES_SYSTEMCTL_User=bob",
				"RESET_RULES_SYSTEMCTL_Group=",
			},
			want: "bob:bob\n",
		},
		{
			name:    "execstart space form",
			program: "execstart_config_path",
			env:     []string{"RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config /etc/vault.hcl extra"},
			want:    "/etc/vault.hcl\n",
		},
		{
			name:    "execstart equals form",
			program: "execstart_config_path",
			env:     []string{"RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config=/etc/vault2.hcl"},
			want:    "/etc/vault2.hcl\n",
		},
		{
			name:    "execstart stops at semicolon",
			program: "execstart_config_path",
			env:     []string{"RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config /etc/vault.hcl; echo"},
			want:    "/etc/vault.hcl\n",
		},
		{
			name:    "execstart missing",
			program: "execstart_config_path",
			env:     []string{"RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server"},
			want:    "",
		},
		{
			name:    "raft path from explicit override",
			program: "detect_raft_path no",
			env: []string{
				"VAULT_RAFT_PATH=/explicit/raft",
				"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + config,
			},
			want: "/explicit/raft",
		},
		{
			name:    "raft path from config",
			program: "detect_raft_path no",
			env:     []string{"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + config},
			want:    raft,
		},
		{
			name:    "raft path missing config",
			program: "detect_raft_path no || true",
			env:     []string{"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + filepath.Join(base, "absent.hcl")},
			want:    "",
		},
		{
			name:    "address explicit override",
			program: "detect_vault_addr no",
			env: []string{
				"VAULT_ADDR=https://explicit-vault:8200",
				"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + config,
			},
			want: "https://explicit-vault:8200",
		},
		{
			name:    "address from api_addr",
			program: "detect_vault_addr no",
			env:     []string{"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + config},
			want:    "https://api-config.test:8200",
		},
		{
			name:    "address default",
			program: "detect_vault_addr no",
			env:     []string{"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + filepath.Join(base, "absent.hcl")},
			want:    "https://127.0.0.1:8200",
		},
		{
			name:    "address from summary",
			program: "VAULT_WORKLOAD_AUTH_SUMMARY_PATH=" + strconv.Quote(summaryFile) + "\ndetect_vault_addr no",
			env:     []string{"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + filepath.Join(base, "absent.hcl")},
			want:    "https://summary-vault.test:8200",
		},
		{
			name:    "cacert explicit override",
			program: "detect_vault_cacert no",
			env: []string{
				"VAULT_CACERT=" + caFile,
				"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + config,
			},
			want: caFile,
		},
		{
			name:    "cacert from config",
			program: "detect_vault_cacert no",
			env:     []string{"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + config},
			want:    caFile,
		},
		{
			name:    "read config empty path fails",
			program: "read_config_content yes",
			env:     []string{"REMOTE_ALPHA_VAULT_CONFIG_PATH="},
			want:    "",
		},
		{
			name:    "read config missing path fails",
			program: "read_config_content no",
			env:     []string{"REMOTE_ALPHA_VAULT_CONFIG_PATH=" + filepath.Join(base, "absent-read.hcl")},
			want:    "",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			calls := filepath.Join(t.TempDir(), "calls")
			env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t), append([]string{
				"HOME=" + filepath.Join(base, "home"),
				"RESET_RULES_CALLS=" + calls,
				"RESET_RULES_REAL_PYTHON3=" + mustResetVaultRulesRealPython(t),
			}, tc.env...)...)
			stdout, stderr, code := runResetVaultRulesShell(t, helper, tc.program, "", env)
			if tc.name == "read config empty path fails" || tc.name == "read config missing path fails" {
				if code == 0 || stdout != "" {
					t.Fatalf("read_config_content accepted %s: exit=%d stdout=%q stderr=%q", tc.name, code, stdout, stderr)
				}
				return
			}
			if code != 0 || stdout != tc.want {
				t.Fatalf("got exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, tc.want)
			}
		})
	}
}

func TestResetVaultRulesParseConfigField(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	fakeBin := setupResetVaultRulesFakeBin(t)
	base := mustResetVaultRulesTempDir(t)
	env := buildResetVaultRulesEnv(t, fakeBin, "HOME="+filepath.Join(base, "home"), "RESET_RULES_CALLS="+filepath.Join(base, "calls"))
	cases := []struct {
		name, field, config, want string
	}{{
		name:  "raft storage",
		field: "raft_path",
		config: `storage "raft" {
  path = "/opt/vault/raft"
}`,
		want: "/opt/vault/raft\n",
	}, {
		name:  "file storage",
		field: "raft_path",
		config: `storage "file" {
  path = "/opt/vault/file"
}`,
		want: "/opt/vault/file\n",
	}, {
		name:  "raft preferred over file",
		field: "raft_path",
		config: `storage "file" {
  path = "/opt/vault/file"
}
storage "raft" {
  path = "/opt/vault/raft"
}`,
		want: "/opt/vault/raft\n",
	}, {
		name:  "file used when raft has no path",
		field: "raft_path",
		config: `storage "raft" {
}
storage "file" {
  path = "/opt/vault/file"
}`,
		want: "/opt/vault/file\n",
	}, {
		name:  "raft path trimmed",
		field: "raft_path",
		config: `storage "raft" {
  path = " /opt/vault/raft "
}`,
		want: "/opt/vault/raft\n",
	}, {
		name:   "api_addr",
		field:  "api_addr",
		config: `  api_addr = "https://api.test:8200"`,
		want:   "https://api.test:8200\n",
	}, {
		name:  "listener https",
		field: "listener_addr",
		config: `listener "tcp" {
  address = "10.0.0.10:8200"
  tls_disable = false
}`,
		want: "https://10.0.0.10:8200\n",
	}, {
		name:  "listener tls_disable true is http",
		field: "listener_addr",
		config: `listener "tcp" {
  address = "10.0.0.10:8200"
  tls_disable = true
}`,
		want: "http://10.0.0.10:8200\n",
	}, {
		name:  "listener tls_disable 1 is http",
		field: "listener_addr",
		config: `listener "tcp" {
  address = "10.0.0.10:8200"
  tls_disable = 1
}`,
		want: "http://10.0.0.10:8200\n",
	}, {
		name:  "listener wildcard host rewritten",
		field: "listener_addr",
		config: `listener "tcp" {
  address = "0.0.0.0:8200"
  tls_disable = false
}`,
		want: "https://127.0.0.1:8200\n",
	}, {
		name:  "tls client ca preferred",
		field: "tls_client_ca_file",
		config: `listener "tcp" {
  tls_client_ca_file = "/etc/vault/client-ca.pem"
  tls_ca_file = "/etc/vault/server-ca.pem"
}`,
		want: "/etc/vault/client-ca.pem\n",
	}, {
		name:  "tls ca fallback",
		field: "tls_client_ca_file",
		config: `listener "tcp" {
  tls_ca_file = "/etc/vault/server-ca.pem"
}`,
		want: "/etc/vault/server-ca.pem\n",
	}, {
		name:  "missing field",
		field: "api_addr",
		config: `listener "tcp" {
  address = "0.0.0.0:8200"
}`,
		want: "",
	}}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, code := runResetVaultRulesShell(t, helper, "parse_config_field "+tc.field, tc.config, env)
			if code != 0 || stdout != tc.want {
				t.Fatalf("got exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, tc.want)
			}
		})
	}
}

func TestResetVaultRulesValidateRaftPath(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	fakeBin := setupResetVaultRulesFakeBin(t)
	base := mustResetVaultRulesTempDir(t)
	env := buildResetVaultRulesEnv(t, fakeBin, "HOME="+filepath.Join(base, "home"), "RESET_RULES_CALLS="+filepath.Join(base, "calls"))
	accepted := []string{"/opt/vault/raft", "/var/lib/vault/data/raft", "/srv/vault/raft", "/home/alice/raft"}
	for _, path := range accepted {
		path := path
		t.Run("accepts "+path, func(t *testing.T) {
			stdout, stderr, code := runResetVaultRulesShell(t, helper, `validate_raft_path "$VALUE"`, "", append(env, "VALUE="+path))
			if code != 0 || stdout != "" || stderr != "" {
				t.Fatalf("validate_raft_path %q: exit=%d stdout=%q stderr=%q", path, code, stdout, stderr)
			}
		})
	}
	refused := []struct {
		name, value, kind string
	}{
		{name: "empty", value: "", kind: "empty"},
		{name: "relative", value: "opt/vault/raft", kind: "must be absolute"},
		{name: "newline", value: "/opt/vault/raft\nother", kind: "newlines"},
		{name: "dot dot", value: "/opt/vault/raft/../other", kind: "'..'"},
		{name: "slash", value: "/", kind: "refusing broad Vault raft path"},
		{name: "var", value: "/var", kind: "refusing broad Vault raft path"},
		{name: "var slash", value: "/var/", kind: "refusing broad Vault raft path"},
		{name: "var lib", value: "/var/lib", kind: "refusing broad Vault raft path"},
		{name: "var lib slash", value: "/var/lib/", kind: "refusing broad Vault raft path"},
		{name: "opt", value: "/opt", kind: "refusing broad Vault raft path"},
		{name: "opt slash", value: "/opt/", kind: "refusing broad Vault raft path"},
		{name: "home", value: "/home", kind: "refusing broad Vault raft path"},
		{name: "etc", value: "/etc", kind: "refusing broad Vault raft path"},
		{name: "etc slash", value: "/etc/", kind: "refusing broad Vault raft path"},
		{name: "usr", value: "/usr", kind: "refusing broad Vault raft path"},
		{name: "usr slash", value: "/usr/", kind: "refusing broad Vault raft path"},
		{name: "tmp", value: "/tmp", kind: "refusing broad Vault raft path"},
		{name: "tmp slash", value: "/tmp/", kind: "refusing broad Vault raft path"},
	}
	for _, tc := range refused {
		tc := tc
		t.Run("refuses "+tc.name, func(t *testing.T) {
			stdout, stderr, code := runResetVaultRulesShell(t, helper, `validate_raft_path "$VALUE"`, "", append(env, "VALUE="+tc.value))
			if code != 1 {
				t.Fatalf("validate_raft_path %q accepted or wrong exit: exit=%d stdout=%q stderr=%q", tc.value, code, stdout, stderr)
			}
			if !strings.Contains(stderr, tc.kind) {
				t.Fatalf("validate_raft_path %q refusal missing %q: %q", tc.value, tc.kind, stderr)
			}
		})
	}
}

func TestResetVaultRulesVaultEnvPrefix(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, []byte("ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	program := `vault_env_prefix "$ADDR" "$CACERT"
printf 'ADDR=%s\n' "${VAULT_ADDR-<unset>}"
printf 'CACERT=%s\n' "${VAULT_CACERT-<unset>}"
vault_cli status >/dev/null`
	type row struct {
		name, addr, cacert, wantProblem string
	}
	noCAProblem := "found no CA file to check Vault's certificate with, so nothing was sent to Vault; " +
		"run remote_alpha_reset_disposable_vault.sh on the host with --vault-cacert <file>"
	cannotReadProblem := func(path string) string {
		return me.Username + " cannot read a CA file at " + path + " to check Vault's certificate with, " +
			"so nothing was sent to Vault; run remote_alpha_reset_disposable_vault.sh on the host with --vault-cacert <file>"
	}
	notHTTPSProblem := func(addr string) string {
		return "the Vault address " + addr + " does not start with https://, " +
			"so Vault's certificate cannot be checked and nothing was sent to it; " +
			"run remote_alpha_reset_disposable_vault.sh on the host with --vault-addr https://<host>:<port>"
	}
	rows := []row{
		{name: "readable CA", addr: "https://vault.test:8200", cacert: ca},
		{name: "no CA", addr: "https://vault.test:8200", wantProblem: noCAProblem},
		{name: "missing CA", addr: "https://vault.test:8200", cacert: ca + ".gone", wantProblem: cannotReadProblem(ca + ".gone")},
		{name: "not https", addr: "http://vault.test:8200", cacert: ca, wantProblem: notHTTPSProblem("http://vault.test:8200")},
	}
	if os.Geteuid() != 0 {
		unreadable := filepath.Join(base, "unreadable-ca.pem")
		if err := os.WriteFile(unreadable, []byte("ca\n"), 0o000); err != nil {
			t.Fatalf("write unreadable ca: %v", err)
		}
		rows = append(rows, row{name: "unreadable CA", addr: "https://vault.test:8200", cacert: unreadable,
			wantProblem: cannotReadProblem(unreadable)})
	}
	for _, tc := range rows {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			fakeBin := setupResetVaultRulesFakeBin(t)
			calls := filepath.Join(t.TempDir(), "calls")
			env := buildResetVaultRulesEnv(t, fakeBin,
				"HOME="+filepath.Join(base, "home"),
				"RESET_RULES_CALLS="+calls,
				"ADDR="+tc.addr,
				"CACERT="+tc.cacert,
				"VAULT_SKIP_VERIFY=true",
				"VAULT_TOKEN=ambient-token",
			)
			stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
			if tc.wantProblem != "" {
				if code != 1 || stdout != "" || stderr != "[ERROR] "+tc.wantProblem+"\n" {
					t.Fatalf("refusal: exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, tc.wantProblem)
				}
				if log := readResetVaultRulesCalls(t, calls); log != "" {
					t.Fatalf("refusal ran Vault CLI:\n%s", log)
				}
				return
			}
			want := "ADDR=https://vault.test:8200\nCACERT=" + ca + "\n"
			if code != 0 || stdout != want || stderr != "" {
				t.Fatalf("with readable CA: exit=%d stdout=%q stderr=%q, want %q", code, stdout, stderr, want)
			}
			log := readResetVaultRulesCalls(t, calls)
			for _, wantLine := range []string{
				"vault status\n",
				"vault-env addr=https://vault.test:8200\n",
				"vault-env cacert=" + ca + "\n",
				"vault-env skip=<unset>\n",
				"vault-env token=<unset>\n",
			} {
				if !strings.Contains(log, wantLine) {
					t.Fatalf("Vault CLI log missing %q:\n%s", wantLine, log)
				}
			}
		})
	}
}

func TestResetVaultRulesTTYRequirements(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	script := `import os
import pty
import subprocess
import sys

helper = sys.argv[1]
body = "set -euo pipefail\nsource \"$1\"\nrequire_tty"

def run_case(name, stdin_tty, stdout_tty):
    masters = []
    slave_in = None
    slave_out = None
    if stdin_tty:
        master_in, slave_in = pty.openpty()
        masters.append(master_in)
    if stdout_tty:
        master_out, slave_out = pty.openpty()
        masters.append(master_out)
    stdin_fd = slave_in if stdin_tty else subprocess.PIPE
    stdout_fd = slave_out if stdout_tty else subprocess.PIPE
    proc = subprocess.Popen(["/bin/bash", "-c", body, "reset-vault-rules", helper], stdin=stdin_fd, stdout=stdout_fd, stderr=subprocess.PIPE)
    if slave_in is not None:
        os.close(slave_in)
    if slave_out is not None:
        os.close(slave_out)
    _, err = proc.communicate()
    for fd in masters:
        os.close(fd)
    print(f"{name}|{proc.returncode}|{err.decode().strip()}")

run_case("no_tty", False, False)
try:
    master, slave = pty.openpty()
    os.close(master)
    os.close(slave)
except OSError:
    print("no_pty|0|")
    sys.exit(0)
for name, stdin_tty, stdout_tty in [("stdin_pipe", False, True), ("stdout_pipe", True, False), ("both_tty", True, True)]:
    run_case(name, stdin_tty, stdout_tty)
`
	pyFile := filepath.Join(t.TempDir(), "tty_cases.py")
	if err := os.WriteFile(pyFile, []byte(script), 0o600); err != nil {
		t.Fatalf("write pty script: %v", err)
	}
	fakeBin := setupResetVaultRulesFakeBin(t)
	env := buildResetVaultRulesEnv(t, fakeBin, "HOME="+t.TempDir(), "RESET_RULES_CALLS="+filepath.Join(t.TempDir(), "calls"))
	stdout, stderr, code := runResetVaultRulesCommand(t, "/bin/bash", []string{"-c", `exec "$PY" -I "$SCRIPT" "$HELPER"`, "run"}, t.TempDir(), append(env,
		"PY="+mustResetVaultRulesRealPython(t),
		"SCRIPT="+pyFile,
		"HELPER="+helper,
	), "")
	if code != 0 {
		t.Fatalf("pty driver failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	seen := map[string]bool{}
	ptyUnavailable := false
	for _, line := range lines {
		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 {
			t.Fatalf("bad pty line %q", line)
		}
		seen[parts[0]] = true
		switch parts[0] {
		case "no_tty":
			if parts[1] != "1" || !strings.Contains(line, "requires interactive stdin") {
				t.Fatalf("no tty: %s", line)
			}
		case "stdin_pipe":
			if parts[1] != "1" || !strings.Contains(line, "requires interactive stdin") {
				t.Fatalf("stdin pipe: %s", line)
			}
		case "stdout_pipe":
			if parts[1] != "1" || !strings.Contains(line, "requires interactive stdout") {
				t.Fatalf("stdout pipe: %s", line)
			}
		case "both_tty":
			if parts[1] != "0" {
				t.Fatalf("both tty: %s", line)
			}
		case "no_pty":
			ptyUnavailable = true
		default:
			t.Fatalf("unknown pty case %q", parts[0])
		}
	}
	if !seen["no_tty"] {
		t.Fatalf("pty driver did not run no-tty case: %q", stdout)
	}
	if ptyUnavailable {
		t.Log("pseudo-terminal devices are refused here; stdin/stdout terminal combinations were not run")
		return
	}
	for _, name := range []string{"stdin_pipe", "stdout_pipe", "both_tty"} {
		if !seen[name] {
			t.Fatalf("pty driver did not run %s: %q", name, stdout)
		}
	}
}

func TestResetVaultRulesConfirmPhrase(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	fakeBin := setupResetVaultRulesFakeBin(t)
	base := mustResetVaultRulesTempDir(t)
	env := buildResetVaultRulesEnv(t, fakeBin, "HOME="+filepath.Join(base, "home"), "RESET_RULES_CALLS="+filepath.Join(base, "calls"))
	program := `confirm "Confirm test reset"`
	stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "RESET DISPOSABLE REMOTE ALPHA VAULT\n", env)
	if code != 0 {
		t.Fatalf("exact phrase refused: exit=%d stderr=%q", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("confirmation prompt went to stdout: %q", stdout)
	}
	for _, want := range []string{"Confirm test reset", "Type exactly: RESET DISPOSABLE REMOTE ALPHA VAULT", "> "} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("confirmation prompt missing %q: %q", want, stderr)
		}
	}
	for _, wrong := range []string{"\n", "wrong phrase\n", "RESET DISPOSABLE REMOTE ALPHA VAULT \n", "reset disposable remote alpha vault\n"} {
		stdout, stderr, code = runResetVaultRulesShell(t, helper, program, wrong, env)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "confirmation phrase did not match; no changes made") {
			t.Fatalf("wrong phrase %q: exit=%d stdout=%q stderr=%q", wrong, code, stdout, stderr)
		}
	}
}

func TestResetVaultRulesVaultStatusJSONAndFields(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	calls := filepath.Join(base, "calls")
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, []byte("ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"VAULT_ADDR=https://status.test:8200",
		"VAULT_CACERT="+ca,
		`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false,"note":"ok"}`,
		"RESET_RULES_VAULT_STATUS_STDERR=status-noise",
	)
	stdout, stderr, code := runResetVaultRulesShell(t, helper, "vault_status_json", "", env)
	if code != 0 || stdout != `{"initialized":true,"sealed":false,"note":"ok"}`+"\n" || stderr != "" {
		t.Fatalf("vault_status_json: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	program := `printf '%s' "$JSON" | vault_status_field "$FIELD"`
	fieldCases := []struct {
		name, json, field, want string
		code                    int
	}{
		{name: "bool true", json: `{"initialized":true}`, field: "initialized", want: "true\n"},
		{name: "bool false", json: `{"sealed":false}`, field: "sealed", want: "false\n"},
		{name: "string", json: `{"version":"1.2.3"}`, field: "version", want: "1.2.3\n"},
		{name: "number", json: `{"n":42}`, field: "n", want: "42\n"},
		{name: "missing", json: `{"initialized":true}`, field: "sealed", code: 1},
		{name: "invalid json", json: `not-json`, field: "sealed", code: 1},
	}
	for _, tc := range fieldCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			env := append(append([]string{}, env...), "JSON="+tc.json, "FIELD="+tc.field)
			stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
			if code != tc.code || stdout != tc.want {
				t.Fatalf("vault_status_field: exit=%d stdout=%q stderr=%q, want exit=%d stdout=%q", code, stdout, stderr, tc.code, tc.want)
			}
			if tc.name == "invalid json" && stderr != "" {
				t.Fatalf("invalid status JSON printed to stderr: %q", stderr)
			}
		})
	}
}

func TestResetVaultRulesPrintVaultStatusUsesSummaryEvidence(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	summaryDir := filepath.Join(base, "summary")
	if err := os.MkdirAll(summaryDir, 0o755); err != nil {
		t.Fatalf("mkdir summary: %v", err)
	}
	summary := filepath.Join(summaryDir, "vault-workload-auth-summary.json")
	content := `{"checked_at":"2026-01-02T03:04:05Z","vault":{"initialized":true,"sealed":false,"health_http_status":503}}`
	if err := os.WriteFile(summary, []byte(content), 0o600); err != nil {
		t.Fatalf("write summary: %v", err)
	}
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, []byte("ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	program := `VAULT_WORKLOAD_AUTH_SUMMARY_PATH=` + strconv.Quote(summary) + `
print_vault_status`
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"VAULT_ADDR=https://status.test:8200",
		"VAULT_CACERT="+ca,
		"RESET_RULES_VAULT_STATUS_DEFAULT=__FAIL__",
	)
	stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
	if code != 1 {
		t.Fatalf("print_vault_status with unavailable CLI: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Vault status is unavailable from the CLI at https://status.test:8200",
		"checked_at=2026-01-02T03:04:05Z initialized=true sealed=false health_http_status=503",
		"evidence only and may be stale",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("unavailable status output missing %q:\n%s", want, stderr)
		}
	}
	partial := filepath.Join(summaryDir, "partial.json")
	if err := os.WriteFile(partial, []byte(`{"vault":{"sealed":true}}`), 0o600); err != nil {
		t.Fatalf("write partial summary: %v", err)
	}
	program = `VAULT_WORKLOAD_AUTH_SUMMARY_PATH=` + strconv.Quote(partial) + `
print_vault_status || true`
	stdout, stderr, code = runResetVaultRulesShell(t, helper, program, "", env)
	if code != 0 || !strings.Contains(stderr, "sealed=true") {
		t.Fatalf("partial summary evidence: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	availableCa := filepath.Join(base, "available-ca.pem")
	if err := os.WriteFile(availableCa, []byte("ca\n"), 0o644); err != nil {
		t.Fatalf("write available ca: %v", err)
	}
	availableEnv := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+filepath.Join(base, "calls-available"),
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"VAULT_ADDR=https://status.test:8200",
		"VAULT_CACERT="+availableCa,
		`RESET_RULES_VAULT_STATUS_DEFAULT={"initialized":true,"sealed":false}`,
	)
	program = `print_vault_status`
	stdout, stderr, code = runResetVaultRulesShell(t, helper, program, "", availableEnv)
	if code != 0 || !strings.Contains(stdout, "initialized=true sealed=false") {
		t.Fatalf("available status: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestResetVaultRulesSummaryField(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	summaryDir := filepath.Join(base, "summary")
	if err := os.MkdirAll(summaryDir, 0o755); err != nil {
		t.Fatalf("mkdir summary: %v", err)
	}
	summary := filepath.Join(summaryDir, "summary.json")
	content := `{"checked_at":"2026-01-02T03:04:05Z","flag":true,"off":false,"count":200,"vault":{"address":"https://summary.test:8200"}}`
	if err := os.WriteFile(summary, []byte(content), 0o600); err != nil {
		t.Fatalf("write summary: %v", err)
	}
	program := `VAULT_WORKLOAD_AUTH_SUMMARY_PATH=` + strconv.Quote(summary) + `
summary_field "$FIELD"`
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
	)
	cases := []struct {
		field, want string
		code        int
	}{
		{field: "vault.address", want: "https://summary.test:8200\n"},
		{field: "checked_at", want: "2026-01-02T03:04:05Z\n"},
		{field: "flag", want: "true\n"},
		{field: "off", want: "false\n"},
		{field: "count", want: "200\n"},
		{field: "vault.missing", code: 1},
		{field: "vault.address.deeper", code: 1},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.field, func(t *testing.T) {
			stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", append(env, "FIELD="+tc.field))
			if code != tc.code || stdout != tc.want {
				t.Fatalf("summary_field %s: exit=%d stdout=%q stderr=%q, want exit=%d stdout=%q", tc.field, code, stdout, stderr, tc.code, tc.want)
			}
		})
	}
	if os.Geteuid() != 0 {
		unreadable := filepath.Join(summaryDir, "unreadable.json")
		if err := os.WriteFile(unreadable, []byte(content), 0o000); err != nil {
			t.Fatalf("write unreadable summary: %v", err)
		}
		program := `VAULT_WORKLOAD_AUTH_SUMMARY_PATH=` + strconv.Quote(unreadable) + `
summary_field checked_at`
		stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
		if code == 0 || stdout != "" || stderr != "" {
			t.Fatalf("unreadable summary: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	}
}

func TestResetVaultRulesWaitForVaultStatusLimits(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	calls := filepath.Join(base, "calls")
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, []byte("ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"VAULT_ADDR=https://wait.test:8200",
		"VAULT_CACERT="+ca,
		"RESET_RULES_VAULT_STATUS_DEFAULT=__FAIL__",
	)
	program := `wait_for_vault_status`
	stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
	if code != 1 || stdout != "" {
		t.Fatalf("wait failure: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "Vault CLI did not become reachable at https://wait.test:8200") {
		t.Fatalf("wait refusal missing address: %q", stderr)
	}
	noAnswer := "Vault CLI did not become reachable at https://wait.test:8200; if Vault runs there, check that its certificate names that address " +
		"and was signed by the CA in " + ca + ", or give the right one with --vault-cacert <file>"
	if !strings.Contains(stderr, noAnswer) {
		t.Fatalf("wait refusal missing CA message %q: %q", noAnswer, stderr)
	}
	log := readResetVaultRulesCalls(t, calls)
	// One minute: a look, and 30 more with 2 seconds before each.
	if got := strings.Count(log, "vault status -format=json\n"); got != 31 {
		t.Fatalf("wait made %d status calls, want 31:\n%s", got, log)
	}
	if got := strings.Count(log, "sleep 2\n"); got != 30 {
		t.Fatalf("wait slept %d times with 2, want 30:\n%s", got, log)
	}
	calls2 := filepath.Join(base, "calls-success")
	env2 := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls2,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"VAULT_ADDR=https://wait.test:8200",
		"VAULT_CACERT="+ca,
		"RESET_RULES_VAULT_STATUS_DEFAULT=__FAIL__",
		`RESET_RULES_VAULT_STATUS_2={"initialized":true,"sealed":false}`,
	)
	stdout, stderr, code = runResetVaultRulesShell(t, helper, program, "", env2)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("wait success on second call: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	log = readResetVaultRulesCalls(t, calls2)
	if got := strings.Count(log, "vault status -format=json\n"); got != 2 {
		t.Fatalf("wait on second call made %d status calls, want 2:\n%s", got, log)
	}
	if got := strings.Count(log, "sleep 2\n"); got != 1 {
		t.Fatalf("wait on second call slept %d times, want 1:\n%s", got, log)
	}
}

func overrideResetVaultRulesEnv(env []string, entries ...string) []string {
	values := map[string]string{}
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	result := make([]string, 0, len(values))
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}

type ResetVaultRulesModeSetup struct {
	scripts, helper, base, config, ca, raft, oldFile, calls, fakeBin, username, group string
	env                                                                               []string
}

// resetVaultRulesWhose is the look whose Vault answers at the address in the
// config of a mode. It changes nothing.
const resetVaultRulesWhose = "sudo python3 -I - https://mode-vault.test:8200 4711\n"

func setupResetVaultRulesMode(t *testing.T) ResetVaultRulesModeSetup {
	t.Helper()
	scripts := resetHelperCheckout(t)
	helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	parent := filepath.Join(base, "opt-vault")
	raft := filepath.Join(parent, "raft")
	if err := os.MkdirAll(raft, 0o700); err != nil {
		t.Fatalf("mkdir raft: %v", err)
	}
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatalf("chmod raft parent: %v", err)
	}
	oldFile := filepath.Join(raft, "raft.db")
	if err := os.WriteFile(oldFile, []byte("old raft bytes\n"), 0o600); err != nil {
		t.Fatalf("write old raft file: %v", err)
	}
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, []byte("ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	config := filepath.Join(base, "vault.hcl")
	writeResetVaultRulesConfig(t, config, raft, "https://mode-vault.test:8200", ca)
	fakeBin := setupResetVaultRulesFakeBin(t)
	calls := filepath.Join(base, "calls")
	username, group := readResetVaultRulesUserAndGroup(t)
	env := buildResetVaultRulesEnv(t, fakeBin,
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"RESET_RULES_SUDO_N_TRUE_EXIT=1",
		"RESET_RULES_SYSTEMCTL_Id=vault.service",
		"RESET_RULES_SYSTEMCTL_LoadState=loaded",
		"RESET_RULES_SYSTEMCTL_MainPID=4711",
		"RESET_RULES_SYSTEMCTL_InvocationID=this-start",
		"RESET_RULES_SYSTEMCTL_ActiveState=active",
		"RESET_RULES_SYSTEMCTL_FragmentPath=/etc/systemd/system/vault.service",
		"RESET_RULES_SYSTEMCTL_DropInPaths=",
		"RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config "+config,
		"RESET_RULES_SYSTEMCTL_User="+username,
		"RESET_RULES_SYSTEMCTL_Group="+group,
		`RESET_RULES_VAULT_STATUS_DEFAULT={"initialized":true,"sealed":false}`,
	)
	return ResetVaultRulesModeSetup{
		scripts: scripts, helper: helper, base: base, config: config, ca: ca, raft: raft,
		oldFile: oldFile, calls: calls, fakeBin: fakeBin, username: username, group: group, env: env,
	}
}

func TestResetVaultRulesUnsealOnlyActiveVault(t *testing.T) {
	t.Parallel()
	f := setupResetVaultRulesMode(t)
	env := overrideResetVaultRulesEnv(f.env,
		"RESET_RULES_SYSTEMCTL_ActiveState=active",
		"VAULT_TOKEN=ambient-token",
	)
	stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only"}, "require_tty() { :; }", "", env)
	if code != 0 {
		t.Fatalf("unseal-only failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Mode: unseal-only",
		"Vault unit: vault.service",
		"Vault config path: " + f.config,
		"Vault CLI address: https://mode-vault.test:8200",
		"vault.service is already active",
		"Vault already reports sealed=false; no unseal prompt needed.",
		"Vault sealed=false verified.",
		"Post-unseal workload-auth checker skipped",
		"remote-alpha-live-refresh",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("unseal-only output missing %q:\n%s", want, stdout)
		}
	}
	log := readResetVaultRulesCalls(t, f.calls)
	// Root looks whose Vault answers, once, and does nothing else.
	if got := strings.Count(log, resetVaultRulesWhose); got != 1 {
		t.Fatalf("unseal-only asked %d times whose Vault answers, want 1:\n%s", got, log)
	}
	log = strings.Replace(log, resetVaultRulesWhose, "", 1)
	for _, forbidden := range []string{
		"systemctl stop", "systemctl start", "systemctl restart", "vault operator",
		"sudo cat", "sudo ", "backup", "ambient-token",
	} {
		if strings.Contains(log, forbidden) {
			t.Fatalf("unseal-only called %q:\n%s", forbidden, log)
		}
	}
	if strings.Contains(stdout, "ambient-token") || strings.Contains(stderr, "ambient-token") {
		t.Fatalf("unseal-only printed ambient token:\n%s\n%s", stdout, stderr)
	}
	if got := strings.Count(log, "vault status -format=json\n"); got != 3 {
		t.Fatalf("unseal-only made %d status calls, want 3:\n%s", got, log)
	}
	if !strings.Contains(log, "vault-env addr=https://mode-vault.test:8200") || !strings.Contains(log, "vault-env cacert="+f.ca) {
		t.Fatalf("Vault CLI did not receive config address and CA:\n%s", log)
	}
	if !strings.Contains(log, "vault-env skip=<unset>") || !strings.Contains(log, "vault-env token=<unset>") {
		t.Fatalf("Vault CLI kept skip-verify or ambient token:\n%s", log)
	}
	if got := mustRead(t, f.oldFile); got != "old raft bytes\n" {
		t.Fatalf("unseal-only changed raft data: %q", got)
	}
}

func TestResetVaultRulesUnsealOnlyInactiveStartsAndUnseals(t *testing.T) {
	t.Parallel()
	f := setupResetVaultRulesMode(t)
	env := overrideResetVaultRulesEnv(f.env,
		"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
		`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":true}`,
		`RESET_RULES_VAULT_STATUS_2={"initialized":true,"sealed":true}`,
		`RESET_RULES_VAULT_STATUS_3={"initialized":true,"sealed":false}`,
	)
	stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only"}, "require_tty() { :; }", "\n", env)
	if code != 0 {
		t.Fatalf("unseal-only failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Mode: unseal-only",
		"Vault unit: vault.service",
		"Vault config path: " + f.config,
		"Vault CLI address: https://mode-vault.test:8200",
		"vault.service must be started: its current state is inactive",
		"Starting vault.service",
		"Vault initialized=true sealed=true",
		"Vault sealed=false verified.",
		"remote-alpha-live-refresh",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("unseal-only output missing %q:\n%s", want, stdout)
		}
	}
	for _, want := range []string{
		"The next command prompts for the existing unseal key interactively.",
		"Do not pass the unseal key as a command-line argument, paste it into chat, or store it in shell history.",
		"Press Enter to run vault operator unseal interactively",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("unseal-only stderr missing %q:\n%s", want, stderr)
		}
	}
	log := readResetVaultRulesCalls(t, f.calls)
	if got := countResetVaultRulesLine(log, "systemctl start vault.service"); got != 1 {
		t.Fatalf("systemctl start called %d times, want 1:\n%s", got, log)
	}
	// It stops the guard of this start again, and nothing else.
	others := strings.ReplaceAll(log, "systemctl stop remote-alpha-vault-reset-guard-vault.service\n", "")
	if strings.Contains(log, "systemctl restart") || others == log || strings.Contains(others, "systemctl stop") {
		t.Fatalf("unseal-only used restart, left the guard, or stopped something else:\n%s", log)
	}
	if got := strings.Count(log, "vault operator unseal\n"); got != 1 {
		t.Fatalf("vault operator unseal called %d times, want 1:\n%s", got, log)
	}
	if strings.Contains(log, "vault operator unseal -") {
		t.Fatalf("unseal passed arguments to vault operator unseal:\n%s", log)
	}
	if strings.Contains(log, "vault operator init") {
		t.Fatalf("unseal-only ran init:\n%s", log)
	}
	if got := mustRead(t, f.oldFile); got != "old raft bytes\n" {
		t.Fatalf("unseal-only changed raft data: %q", got)
	}
}

func TestResetVaultRulesUnsealOnlyRefusals(t *testing.T) {
	t.Parallel()
	t.Run("no terminal", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		stdout, stderr, code := runResetVaultRulesScript(t, f.helper, []string{"--unseal-only", "--vault-config-path", f.config}, "\n", f.env)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "requires interactive stdin") {
			t.Fatalf("no tty: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if log := readResetVaultRulesCalls(t, f.calls); log != "" {
			t.Fatalf("no tty ran commands:\n%s", log)
		}
	})
	t.Run("initialized false", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			`RESET_RULES_VAULT_STATUS_DEFAULT={"initialized":false,"sealed":true}`,
		)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only"}, "require_tty() { :; }", "\n", env)
		notInitialized := "Vault is not initialized, and anyone who reaches it can initialize it; " +
			"run --execute-reset, or stop Vault with: sudo systemctl stop vault.service"
		if code != 1 || !strings.Contains(stderr, notInitialized) {
			t.Fatalf("initialized false: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		if strings.Contains(log, "vault operator") {
			t.Fatalf("unseal-only ran operator command on uninitialized vault:\n%s", log)
		}
	})
	t.Run("pre-unseal status unavailable", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":true}`,
			"RESET_RULES_VAULT_STATUS_2=__EMPTY__",
			"RESET_RULES_VAULT_STATUS_3=__EMPTY__",
		)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only"}, "require_tty() { :; }", "\n", env)
		if code != 1 || !strings.Contains(stderr, "Vault status was unavailable before unseal") {
			t.Fatalf("pre-unseal unavailable: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if log := readResetVaultRulesCalls(t, f.calls); strings.Contains(log, "vault operator") {
			t.Fatalf("pre-unseal unavailable ran operator:\n%s", log)
		}
	})
	t.Run("post-unseal status unavailable", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":true}`,
			`RESET_RULES_VAULT_STATUS_2={"initialized":true,"sealed":true}`,
			"RESET_RULES_VAULT_STATUS_DEFAULT=__EMPTY__",
		)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only"}, "require_tty() { :; }", "\n", env)
		if code != 1 || !strings.Contains(stderr, "Vault status was unavailable after unseal") {
			t.Fatalf("post-unseal unavailable: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout, "remote-alpha-live-refresh") {
			t.Fatalf("post-unseal unavailable printed refresh command:\n%s", stdout)
		}
		// One minute: a look, and 30 more with 2 seconds before each.
		_, after, _ := strings.Cut(readResetVaultRulesCalls(t, f.calls), "vault operator unseal\n")
		if looks, waits := strings.Count(after, "vault status -format=json\n"), strings.Count(after, "sleep 2\n"); looks != 31 || waits != 30 {
			t.Fatalf("post-unseal unavailable: %d looks and %d waits, want 31 and 30:\n%s", looks, waits, after)
		}
	})
	t.Run("post-unseal status without sealed", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":true}`,
			`RESET_RULES_VAULT_STATUS_2={"initialized":true,"sealed":true}`,
			`RESET_RULES_VAULT_STATUS_3={"initialized":true}`,
		)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only"}, "require_tty() { :; }", "\n", env)
		if code != 1 || !strings.Contains(stderr, "Vault still reports sealed=unknown") || strings.Contains(stdout, "sealed=false verified") {
			t.Fatalf("status without sealed: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
	t.Run("post-unseal still sealed", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":true}`,
			`RESET_RULES_VAULT_STATUS_2={"initialized":true,"sealed":true}`,
			`RESET_RULES_VAULT_STATUS_3={"initialized":false,"sealed":true}`,
		)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only"}, "require_tty() { :; }", "\n", env)
		if code != 1 || !strings.Contains(stderr, "Vault still reports sealed=true") {
			t.Fatalf("still sealed: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout, "remote-alpha-live-refresh") {
			t.Fatalf("still sealed printed refresh command:\n%s", stdout)
		}
	})
	t.Run("unseal prompt waits for enter", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
			`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":true}`,
			`RESET_RULES_VAULT_STATUS_2={"initialized":true,"sealed":true}`,
			`RESET_RULES_VAULT_STATUS_3={"initialized":true,"sealed":false}`,
		)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only"}, "require_tty() { :; }", "", env)
		if code != 1 {
			t.Fatalf("unseal without enter: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "Press Enter to run vault operator unseal interactively") {
			t.Fatalf("unseal prompt missing:\n%s", stderr)
		}
		if log := readResetVaultRulesCalls(t, f.calls); strings.Contains(log, "vault operator unseal") {
			t.Fatalf("unseal ran before enter:\n%s", log)
		}
	})
	t.Run("post-unseal checker runs", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--unseal-only", "--post-unseal-check"}, "require_tty() { :; }", "", f.env)
		if code != 0 {
			t.Fatalf("post-unseal checker run: exit=%d\n%s\n%s", code, stdout, stderr)
		}
		checker := filepath.Join(f.scripts, "remote_alpha_vault_workload_auth_check.sh")
		log := readResetVaultRulesCalls(t, f.calls)
		if !strings.Contains(log, "sudo "+checker+"\n") {
			t.Fatalf("post-unseal checker was not run with sudo:\n%s", log)
		}
	})
	t.Run("interactive sudo config read", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		shadow := filepath.Join(f.base, "shadow.hcl")
		shadowCa := filepath.Join(f.base, "shadow-ca.pem")
		if err := os.WriteFile(shadowCa, []byte("shadow ca\n"), 0o644); err != nil {
			t.Fatalf("write shadow ca: %v", err)
		}
		writeResetVaultRulesConfig(t, shadow, f.raft, "https://shadow-vault.test:8200", shadowCa)
		missing := filepath.Join(f.base, "missing.hcl")
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SHADOW_CONFIG="+shadow)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper,
			[]string{"--unseal-only", "--vault-config-path", missing}, "require_tty() { :; }", "", env)
		if code != 0 {
			t.Fatalf("unseal with interactive sudo config: exit=%d\n%s\n%s", code, stdout, stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		if !strings.Contains(log, "sudo cat -- "+missing+"\n") {
			t.Fatalf("unseal did not read config with plain sudo cat:\n%s", log)
		}
		if strings.Contains(log, "sudo -n cat --") {
			t.Fatalf("unseal used noninteractive sudo cat:\n%s", log)
		}
		if !strings.Contains(log, "vault-env addr=https://shadow-vault.test:8200") || !strings.Contains(log, "vault-env cacert="+shadowCa) {
			t.Fatalf("unseal did not use shadow config values:\n%s", log)
		}
	})
}

func TestResetVaultRulesMissingCommands(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	cases := []struct {
		mode    string
		command string
	}{
		{mode: "--unseal-only", command: "systemctl"},
		{mode: "--unseal-only", command: "systemd-run"},
		{mode: "--unseal-only", command: "vault"},
		{mode: "--unseal-only", command: "python3"},
		{mode: "--unseal-only", command: "sudo"},
		{mode: "--execute-reset", command: "systemctl"},
		{mode: "--execute-reset", command: "systemd-run"},
		{mode: "--execute-reset", command: "vault"},
		{mode: "--execute-reset", command: "python3"},
		{mode: "--execute-reset", command: "sudo"},
		{mode: "--execute-reset", command: "pgrep"},
	}
	unsealCommands := []string{"systemctl", "systemd-run", "vault", "python3", "sudo"}
	executeCommands := []string{"systemctl", "systemd-run", "vault", "python3", "sudo", "pgrep"}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.mode+"/"+tc.command, func(t *testing.T) {
			fakeBin := t.TempDir()
			commands := unsealCommands
			if tc.mode == "--execute-reset" {
				commands = executeCommands
			}
			for _, name := range commands {
				if name == tc.command {
					continue
				}
				writeExecutable(t, fakeBin, name, "#!/bin/sh\nexit 0\n")
			}
			base := mustResetVaultRulesTempDir(t)
			env := buildResetVaultRulesEnv(t, fakeBin,
				"HOME="+filepath.Join(base, "home"),
				"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
				"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
				"RESET_RULES_NO_SHELL_FUNCTIONS=1",
			)
			env = overrideResetVaultRulesEnv(env, "PATH="+fakeBin)
			stdout, stderr, code := runResetVaultRulesMain(t, helper, []string{tc.mode}, "require_tty() { :; }", "", env)
			if code != 1 || !strings.Contains(stderr, tc.command+" is required") {
				t.Fatalf("missing %s in %s: exit=%d stdout=%q stderr=%q", tc.command, tc.mode, code, stdout, stderr)
			}
		})
	}
}

func TestResetVaultRulesExecuteResetCompletesAndPreservesBackup(t *testing.T) {
	t.Parallel()
	f := setupResetVaultRulesMode(t)
	env := overrideResetVaultRulesEnv(f.env,
		"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
		"VAULT_TOKEN=ambient-token",
		"RESET_RULES_VAULT_INIT_OUTPUT=SECRET-INIT-DO-NOT-PERSIST",
		"RESET_RULES_DATE_UTC=20260102T030405Z",
	)
	stdin := "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n"
	stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", stdin, env)
	if code != 0 {
		t.Fatalf("execute reset failed: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
	for _, want := range []string{
		"Vault unit: vault.service",
		"Vault service user/group: " + f.username + ":" + f.group,
		"Vault config path: " + f.config,
		"Vault raft path to move: " + f.raft,
		"Starting vault.service",
		"Vault sealed=false verified.",
		"Old raft storage backup: " + backup,
		"Post-unseal workload-auth checker skipped",
		"remote-alpha-live-refresh",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("execute reset output missing %q:\n%s", want, stdout)
		}
	}
	for _, want := range []string{
		"Confirm destructive reset for disposable Remote Alpha Vault.",
		"DESTRUCTIVE DISPOSABLE REMOTE ALPHA VAULT RESET",
		"This will stop vault.service, move the existing Vault raft storage aside, and initialize a new Vault.",
		"All existing Vault data in this disposable Alpha storage will become unavailable unless restored from the timestamped backup.",
		"Codex must not run this mode. Only the operator should run it in an interactive SSH terminal.",
		"The reset now runs through to vault operator init, which prints the new unseal key and root token to this terminal.",
		"Do not redirect, tee, screenshot, paste into chat, or store this output anywhere except your private password manager.",
		"Press Enter to run the reset and vault operator init, or Ctrl-C to stop with no changes.",
		"Store the newly printed unseal key and root token in your private password manager now.",
		"Do not put either value in repo files, .out, logs, support bundles, retained bundles, shell history, or prompts.",
		"Press Enter after the secret material has been stored privately",
		"The next command prompts for the unseal key interactively. Do not pass the key as a command-line argument.",
		"Press Enter to run vault operator unseal interactively",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("execute reset prompt missing %q:\n%s", want, stderr)
		}
	}
	readiness := strings.Index(stderr, "Press Enter to run the reset and vault operator init, or Ctrl-C to stop with no changes.")
	for _, warning := range []string{
		"The reset now runs through to vault operator init, which prints the new unseal key and root token to this terminal.",
		"Do not redirect, tee, screenshot, paste into chat, or store this output anywhere except your private password manager.",
	} {
		if at := strings.Index(stderr, warning); at < 0 || at > readiness {
			t.Fatalf("warning %q did not precede the readiness prompt:\n%s", warning, stderr)
		}
	}
	info, err := os.Lstat(f.raft)
	if err != nil {
		t.Fatalf("lstat new raft: %v", err)
	}
	sys := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0o700 || int(sys.Uid) != os.Getuid() || int(sys.Gid) != os.Getgid() {
		t.Fatalf("new raft directory = %v uid=%d gid=%d, want dir 0700 %d:%d", info.Mode(), sys.Uid, sys.Gid, os.Getuid(), os.Getgid())
	}
	entries, err := os.ReadDir(f.raft)
	if err != nil {
		t.Fatalf("read new raft: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("new raft directory is not empty: %v", entries)
	}
	backupInfo, err := os.Lstat(backup)
	if err != nil {
		t.Fatalf("lstat backup: %v", err)
	}
	if !backupInfo.IsDir() || backupInfo.Mode().Perm() != 0o700 {
		t.Fatalf("backup directory = %v, want dir 0700", backupInfo.Mode())
	}
	backupOld := filepath.Join(backup, "raft.db")
	if got := mustRead(t, backupOld); got != "old raft bytes\n" {
		t.Fatalf("backup old data = %q", got)
	}
	log := readResetVaultRulesCalls(t, f.calls)
	for _, want := range []string{
		"date -u +%Y%m%dT%H%M%SZ\n",
		"systemctl stop vault.service\n",
		"pgrep -u " + f.username + "\n",
		"sudo python3 -I - " + f.raft + " " + filepath.Base(backup) + " " + f.username + " " + f.group + "\n",
		"systemctl start vault.service\n",
		"vault operator init -key-shares=1 -key-threshold=1\n",
		"vault operator unseal\n",
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("execute reset calls missing %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "pgrep -x") || strings.Contains(log, "systemctl restart") {
		t.Fatalf("execute reset used wrong stop or pgrep arguments:\n%s", log)
	}
	order := []string{
		"systemctl stop vault.service\n",
		"pgrep -u " + f.username + "\n",
		"sudo python3 -I - ",
		"systemd-run ",
		"systemctl start vault.service\n",
		"vault status -format=json\n",
		"vault operator init -key-shares=1 -key-threshold=1\n",
		"systemctl stop remote-alpha-vault-reset-guard-vault.service\n",
		"vault operator unseal\n",
	}
	position := -1
	for _, step := range order {
		next := strings.Index(log[position+1:], step)
		if next < 0 {
			t.Fatalf("execute reset step %q out of order:\n%s", step, log)
		}
		position += 1 + next
	}
	// One status call while Vault is stopped, one after the start, one after
	// the unseal.
	if got := strings.Count(log, "vault status -format=json\n"); got != 3 {
		t.Fatalf("execute reset made %d status calls, want 3:\n%s", got, log)
	}
	if !strings.Contains(log, "vault-env addr=https://mode-vault.test:8200") || !strings.Contains(log, "vault-env cacert="+f.ca) {
		t.Fatalf("execute reset Vault CLI missing config address or CA:\n%s", log)
	}
	if !strings.Contains(log, "vault-env token=<unset>") {
		t.Fatalf("execute reset passed ambient token to Vault CLI:\n%s", log)
	}
	if strings.Contains(stdout, "ambient-token") || strings.Contains(stderr, "ambient-token") {
		t.Fatalf("execute reset printed ambient token:\n%s\n%s", stdout, stderr)
	}
	err = filepath.Walk(f.base, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if path == f.calls || path == f.calls+".status-count" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(data), "SECRET-INIT-DO-NOT-PERSIST") {
			t.Fatalf("secret was persisted in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk base: %v", err)
	}
}

func TestResetVaultRulesExecuteResetRefusals(t *testing.T) {
	t.Parallel()
	t.Run("wrong phrase changes nothing", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", "wrong phrase\n", f.env)
		if code != 1 || !strings.Contains(stderr, "confirmation phrase did not match; no changes made") {
			t.Fatalf("wrong phrase: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "Confirm destructive reset for disposable Remote Alpha Vault.") ||
			!strings.Contains(stderr, "Type exactly: RESET DISPOSABLE REMOTE ALPHA VAULT") {
			t.Fatalf("wrong phrase prompt missing:\n%s", stderr)
		}
		if strings.Contains(stdout, "Type exactly") {
			t.Fatalf("confirmation prompt went to stdout:\n%s", stdout)
		}
		log := strings.Replace(readResetVaultRulesCalls(t, f.calls), resetVaultRulesWhose, "", 1)
		for _, forbidden := range []string{
			"systemctl stop", "systemctl start", "systemctl restart", "pgrep ",
			"date ", "python3", "vault operator", "sudo systemctl", "sudo pgrep", "sudo python3",
		} {
			if strings.Contains(log, forbidden) {
				t.Fatalf("wrong phrase called %q:\n%s", forbidden, log)
			}
		}
		if got := mustRead(t, f.oldFile); got != "old raft bytes\n" {
			t.Fatalf("wrong phrase changed raft data: %q", got)
		}
		backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
		if _, err := os.Lstat(backup); !os.IsNotExist(err) {
			t.Fatalf("wrong phrase created backup: %v", err)
		}
	})
	t.Run("missing config path", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server")
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", "", env)
		if code != 1 || !strings.Contains(stderr, "could not detect Vault config path from systemd; supply --vault-config-path") {
			t.Fatalf("missing config path: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if log := readResetVaultRulesCalls(t, f.calls); strings.Contains(log, "systemctl stop") || strings.Contains(log, "vault operator") {
			t.Fatalf("missing config path changed host:\n%s", log)
		}
	})
	t.Run("broad raft path", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		broad := filepath.Join(f.base, "broad.hcl")
		writeResetVaultRulesConfig(t, broad, "/tmp", "https://broad-vault.test:8200", f.ca)
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config "+broad)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", "", env)
		if code != 1 || !strings.Contains(stderr, "refusing broad Vault raft path: /tmp") {
			t.Fatalf("broad raft path: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if log := readResetVaultRulesCalls(t, f.calls); strings.Contains(log, "systemctl stop") || strings.Contains(log, "vault operator") {
			t.Fatalf("broad raft path changed host:\n%s", log)
		}
		if got := mustRead(t, f.oldFile); got != "old raft bytes\n" {
			t.Fatalf("broad raft path changed raft data: %q", got)
		}
	})
	t.Run("raft path of another owner", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SYSTEMCTL_User=other-vault-account")
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", "", env)
		if code != 1 || !strings.Contains(stderr, "not to the Vault service user other-vault-account; refusing to move it") {
			t.Fatalf("other owner: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if log := readResetVaultRulesCalls(t, f.calls); strings.Contains(log, "systemctl stop") || strings.Contains(log, "vault operator") {
			t.Fatalf("other owner changed host:\n%s", log)
		}
		if got := mustRead(t, f.oldFile); got != "old raft bytes\n" {
			t.Fatalf("other owner changed raft data: %q", got)
		}
	})
	t.Run("missing raft path", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		emptyConfig := filepath.Join(f.base, "empty.hcl")
		if err := os.WriteFile(emptyConfig, []byte("api_addr = \"https://empty.test:8200\"\n"), 0o644); err != nil {
			t.Fatalf("write empty config: %v", err)
		}
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SYSTEMCTL_ExecStart=/usr/bin/vault server -config "+emptyConfig)
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", "", env)
		if code != 1 || !strings.Contains(stderr, "could not detect Vault raft path; supply --vault-raft-path") {
			t.Fatalf("missing raft path: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if log := readResetVaultRulesCalls(t, f.calls); strings.Contains(log, "systemctl stop") || strings.Contains(log, "vault operator") {
			t.Fatalf("missing raft path changed host:\n%s", log)
		}
	})
	t.Run("existing backup path", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
		if err := os.MkdirAll(backup, 0o700); err != nil {
			t.Fatalf("mkdir existing backup: %v", err)
		}
		sentinel := filepath.Join(backup, "keep.txt")
		if err := os.WriteFile(sentinel, []byte("keep\n"), 0o600); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }",
			"RESET DISPOSABLE REMOTE ALPHA VAULT\n\n", f.env)
		if code != 1 || !strings.Contains(stderr, "backup path already exists: "+backup) {
			t.Fatalf("existing backup: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		log := strings.Replace(readResetVaultRulesCalls(t, f.calls), resetVaultRulesWhose, "", 1)
		if strings.Contains(log, "systemctl stop") || strings.Contains(log, "pgrep ") || strings.Contains(log, "python3") {
			t.Fatalf("existing backup moved data:\n%s", log)
		}
		if got := mustRead(t, sentinel); got != "keep\n" {
			t.Fatalf("existing backup changed sentinel: %q", got)
		}
		if got := mustRead(t, f.oldFile); got != "old raft bytes\n" {
			t.Fatalf("existing backup changed raft data: %q", got)
		}
	})
	t.Run("init failure keeps backup", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
			"RESET_RULES_VAULT_INIT_FAIL=1",
		)
		stdin := "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n"
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", stdin, env)
		if code != 1 {
			t.Fatalf("init failure: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		if !strings.Contains(log, "vault operator init ") || strings.Contains(log, "vault operator unseal") {
			t.Fatalf("init failure calls wrong:\n%s", log)
		}
		backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("init failure lost old data: %q", got)
		}
		entries, err := os.ReadDir(f.raft)
		if err != nil {
			t.Fatalf("read new raft after init failure: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("new raft after init failure is not empty: %v", entries)
		}
		if strings.Contains(stdout, "remote-alpha-live-refresh") {
			t.Fatalf("init failure printed refresh command:\n%s", stdout)
		}
	})
	t.Run("vault unreachable after start", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
			"RESET_RULES_VAULT_STATUS_DEFAULT=__FAIL__",
		)
		stdin := "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n"
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", stdin, env)
		if code != 1 || !strings.Contains(stderr, "Vault CLI did not become reachable at https://mode-vault.test:8200") {
			t.Fatalf("vault unreachable: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		if strings.Contains(log, "vault operator") {
			t.Fatalf("vault unreachable ran operator:\n%s", log)
		}
		if got := strings.Count(log, "sleep 2\n"); got != 30 {
			t.Fatalf("vault unreachable slept %d times, want 30:\n%s", got, log)
		}
		backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("vault unreachable lost old data: %q", got)
		}
		if strings.Contains(stdout, "remote-alpha-live-refresh") {
			t.Fatalf("vault unreachable printed refresh command:\n%s", stdout)
		}
	})
	t.Run("post-unseal status unavailable", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
			`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false}`,
			"RESET_RULES_VAULT_STATUS_DEFAULT=__EMPTY__",
		)
		stdin := "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n"
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", stdin, env)
		if code != 1 || !strings.Contains(stderr, "Vault status was unavailable after unseal") {
			t.Fatalf("post-unseal unavailable: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout, "remote-alpha-live-refresh") {
			t.Fatalf("post-unseal unavailable printed refresh command:\n%s", stdout)
		}
	})
	t.Run("post-unseal still sealed", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
			`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false}`,
			`RESET_RULES_VAULT_STATUS_2={"initialized":false,"sealed":true}`,
		)
		stdin := "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n"
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }", stdin, env)
		if code != 1 || !strings.Contains(stderr, "Vault still reports sealed=true") {
			t.Fatalf("still sealed: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout, "remote-alpha-live-refresh") {
			t.Fatalf("still sealed printed refresh command:\n%s", stdout)
		}
		backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("still sealed lost old data: %q", got)
		}
	})
	t.Run("interactive sudo config", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		shadow := filepath.Join(f.base, "shadow.hcl")
		shadowCa := filepath.Join(f.base, "shadow-ca.pem")
		if err := os.WriteFile(shadowCa, []byte("shadow ca\n"), 0o644); err != nil {
			t.Fatalf("write shadow ca: %v", err)
		}
		writeResetVaultRulesConfig(t, shadow, f.raft, "https://shadow-vault.test:8200", shadowCa)
		missing := filepath.Join(f.base, "missing.hcl")
		env := overrideResetVaultRulesEnv(f.env,
			"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
			"RESET_RULES_SHADOW_CONFIG="+shadow,
		)
		stdin := "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n"
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper,
			[]string{"--execute-reset", "--vault-config-path", missing}, "require_tty() { :; }", stdin, env)
		if code != 0 {
			t.Fatalf("shadow config execute: exit=%d\n%s\n%s", code, stdout, stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		if !strings.Contains(log, "sudo cat -- "+missing+"\n") {
			t.Fatalf("execute did not read config with plain sudo cat:\n%s", log)
		}
		if strings.Contains(log, "sudo -n cat --") {
			t.Fatalf("execute used noninteractive sudo cat:\n%s", log)
		}
		if !strings.Contains(log, "vault-env addr=https://shadow-vault.test:8200") || !strings.Contains(log, "vault-env cacert="+shadowCa) {
			t.Fatalf("execute did not use shadow config values:\n%s", log)
		}
		backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("shadow config execute lost old data: %q", got)
		}
	})
	t.Run("post-unseal checker runs", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SYSTEMCTL_ActiveState=inactive")
		args := []string{"--execute-reset", "--post-unseal-check"}
		stdin := "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n"
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, args, "require_tty() { :; }", stdin, env)
		if code != 0 {
			t.Fatalf("post-unseal checker execute: exit=%d\n%s\n%s", code, stdout, stderr)
		}
		checker := filepath.Join(f.scripts, "remote_alpha_vault_workload_auth_check.sh")
		log := readResetVaultRulesCalls(t, f.calls)
		if !strings.Contains(log, "sudo "+checker+"\n") {
			t.Fatalf("execute did not run post-unseal checker:\n%s", log)
		}
		if !strings.Contains(stdout, "Running repo-supported workload-auth checker with sudo: "+checker) {
			t.Fatalf("execute did not announce checker:\n%s", stdout)
		}
	})
	t.Run("no terminal", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		stdout, stderr, code := runResetVaultRulesScript(t, f.helper,
			[]string{"--execute-reset", "--vault-config-path", f.config}, "wrong phrase\n", f.env)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "requires interactive stdin") {
			t.Fatalf("no tty: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if log := readResetVaultRulesCalls(t, f.calls); log != "" {
			t.Fatalf("no tty ran commands:\n%s", log)
		}
	})
	t.Run("init prompt waits for enter", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SYSTEMCTL_ActiveState=inactive")
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }",
			"RESET DISPOSABLE REMOTE ALPHA VAULT\n", env)
		if code != 1 {
			t.Fatalf("init prompt EOF: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "Press Enter to run the reset and vault operator init, or Ctrl-C to stop with no changes.") {
			t.Fatalf("readiness prompt missing:\n%s", stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		for _, forbidden := range []string{"systemctl stop", "systemctl start", "date ", "python3", "vault operator"} {
			if strings.Contains(log, forbidden) {
				t.Fatalf("reset ran %q without enter:\n%s", forbidden, log)
			}
		}
		if got := mustRead(t, f.oldFile); got != "old raft bytes\n" {
			t.Fatalf("readiness prompt EOF changed raft data: %q", got)
		}
		backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
		if _, err := os.Lstat(backup); !os.IsNotExist(err) {
			t.Fatalf("readiness prompt EOF created backup: %v", err)
		}
	})
	t.Run("store prompt waits for enter", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SYSTEMCTL_ActiveState=inactive")
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }",
			"RESET DISPOSABLE REMOTE ALPHA VAULT\n\n", env)
		if code != 1 {
			t.Fatalf("store prompt EOF: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "Press Enter after the secret material has been stored privately") {
			t.Fatalf("store prompt missing:\n%s", stderr)
		}
		if strings.Contains(stderr, "Press Enter to run vault operator unseal interactively") {
			t.Fatalf("store prompt was skipped:\n%s", stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		if !strings.Contains(log, "vault operator init ") || strings.Contains(log, "vault operator unseal") {
			t.Fatalf("store prompt calls wrong:\n%s", log)
		}
	})
	t.Run("unseal prompt waits for enter", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env, "RESET_RULES_SYSTEMCTL_ActiveState=inactive")
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, "require_tty() { :; }",
			"RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n", env)
		if code != 1 {
			t.Fatalf("unseal prompt EOF: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "Press Enter to run vault operator unseal interactively") {
			t.Fatalf("unseal prompt missing:\n%s", stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		if strings.Contains(log, "vault operator unseal") {
			t.Fatalf("unseal ran without enter:\n%s", log)
		}
	})
	t.Run("post-confirm path change", func(t *testing.T) {
		t.Parallel()
		f := setupResetVaultRulesMode(t)
		env := overrideResetVaultRulesEnv(f.env,
			"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
			"RESET_RULES_RAFT_TO_REPLACE="+f.raft,
		)
		overrides := `require_tty() { :; }
confirm() {
  rm -rf "$RESET_RULES_RAFT_TO_REPLACE"
  printf 'changed\n' > "$RESET_RULES_RAFT_TO_REPLACE"
}`
		stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, overrides, "\n", env)
		if code != 1 || !strings.Contains(stderr, "Vault raft path is not an existing directory: "+f.raft) {
			t.Fatalf("post-confirm change: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		log := readResetVaultRulesCalls(t, f.calls)
		for _, forbidden := range []string{"systemctl stop", "pgrep ", "python3", "date "} {
			if strings.Contains(log, forbidden) {
				t.Fatalf("post-confirm change called %q:\n%s", forbidden, log)
			}
		}
		if got := mustRead(t, f.raft); got != "changed\n" {
			t.Fatalf("post-confirm change path content = %q", got)
		}
		backup := f.raft + ".remote-alpha-reset-backup-20260102T030405Z"
		if _, err := os.Lstat(backup); !os.IsNotExist(err) {
			t.Fatalf("post-confirm change created backup: %v", err)
		}
	})
}

func writeResetVaultRulesPythonWrapper(t *testing.T, fakeBin, base string) (string, string) {
	t.Helper()
	prelude := filepath.Join(base, "prelude.py")
	work := filepath.Join(base, "python-work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatalf("mkdir python work: %v", err)
	}
	content := `import os
import types

events = os.environ.get("RESET_RULES_PYTHON_EVENTS")

def log(message):
    if events:
        with open(events, "a", encoding="utf-8") as handle:
            handle.write(message + "\n")

_real_fchown = os.fchown

def fchown(fd, uid, gid):
    log(f"fchown {uid} {gid}")
    if os.environ.get("RESET_RULES_FCHOWN_RAISE"):
        raise RuntimeError("injected fchown failure")
    if os.environ.get("RESET_RULES_FCHOWN_FAKE"):
        return None
    return _real_fchown(fd, uid, gid)

os.fchown = fchown

_real_fchmod = os.fchmod

def fchmod(fd, mode):
    log(f"fchmod {mode:o}")
    return _real_fchmod(fd, mode)

os.fchmod = fchmod

_real_mkdir = os.mkdir

def mkdir(*args, **kwargs):
    if os.environ.get("RESET_RULES_MKDIR_EXISTS"):
        raise FileExistsError(17, "File exists", args[0])
    return _real_mkdir(*args, **kwargs)

os.mkdir = mkdir

_real_listdir = os.listdir

def listdir(*args, **kwargs):
    result = _real_listdir(*args, **kwargs)
    if os.environ.get("RESET_RULES_LISTDIR_EXTRA"):
        return result + ["planted"]
    return result

os.listdir = listdir

_real_fstat = os.fstat

def fstat(fd):
    result = _real_fstat(fd)
    if os.environ.get("RESET_RULES_FSTAT_FOREIGN"):
        return types.SimpleNamespace(st_uid=result.st_uid + 1)
    return result

os.fstat = fstat

_real_stat = os.stat

def stat(path, *args, **kwargs):
    result = _real_stat(path, *args, **kwargs)
    fake_uid = os.environ.get("RESET_RULES_LEAF_UID")
    if fake_uid:
        return types.SimpleNamespace(st_mode=result.st_mode, st_uid=int(fake_uid))
    return result

os.stat = stat

_real_open = os.open

def open_hook(path, *args, **kwargs):
    if os.environ.get("RESET_RULES_OPEN_FAIL") == path:
        raise OSError(5, "I/O error")
    return _real_open(path, *args, **kwargs)

os.open = open_hook
`
	if err := os.WriteFile(prelude, []byte(content), 0o600); err != nil {
		t.Fatalf("write python prelude: %v", err)
	}
	writeExecutable(t, fakeBin, "python3", `#!/bin/sh
printf 'python3 %s\n' "$*" >> "$RESET_RULES_CALLS"
if [ "$1" = "-I" ] && [ "$2" = "-" ]; then
    shift 2
    combined="$RESET_RULES_WORK/code-$$.py"
    cat "$RESET_RULES_PRELUDE" > "$combined"
    cat >> "$combined"
    exec "$RESET_RULES_REAL_PYTHON3" -I "$combined" "$@"
fi
exec "$RESET_RULES_REAL_PYTHON3" "$@"
`)
	return prelude, work
}

func runResetVaultRulesReplace(t *testing.T, helper, raft, backup, user, group string, env []string) (string, string, int) {
	t.Helper()
	env = overrideResetVaultRulesEnv(env,
		"VAULT_RAFT_PATH="+raft,
		"RESET_RULES_REPLACE_USER="+user,
		"RESET_RULES_REPLACE_GROUP="+group,
		"RESET_RULES_REPLACE_BACKUP="+backup,
		"RESET_RULES_SYSTEMCTL_Id=vault.service",
		"RESET_RULES_SYSTEMCTL_LoadState=loaded",
	)
	program := `replace_raft_directory "$RESET_RULES_REPLACE_USER" "$RESET_RULES_REPLACE_GROUP" "$RESET_RULES_REPLACE_BACKUP"`
	return runResetVaultRulesShell(t, helper, program, "", env)
}

func TestResetVaultRulesDetectRaftPathFallsBackAfterConfigFailure(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	fakeBin := setupResetVaultRulesFakeBin(t)
	env := buildResetVaultRulesEnv(t, fakeBin,
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"REMOTE_ALPHA_VAULT_CONFIG_PATH="+filepath.Join(base, "absent.hcl"),
		"RESET_RULES_CANDIDATE=/opt/vault/raft",
	)
	program := `detect_single_raft_directory_candidate() {
  printf '%s' "$RESET_RULES_CANDIDATE"
}
detect_raft_path no`
	stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
	if code != 0 || stdout != "/opt/vault/raft" || stderr != "" {
		t.Fatalf("raft fallback after config failure: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestResetVaultRulesReplaceRaftDirectoryOutcomes(t *testing.T) {
	t.Parallel()
	t.Run("moves old data and creates an empty private folder", func(t *testing.T) {
		t.Parallel()
		helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
		base, raft, backup, oldPath := setupResetVaultRulesRaftFixture(t)
		calls := filepath.Join(base, "calls")
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+calls,
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 0 {
			t.Fatalf("replace failed: exit=%d\n%s\n%s", code, stdout, stderr)
		}
		info, err := os.Lstat(raft)
		if err != nil {
			t.Fatalf("lstat new raft: %v", err)
		}
		sys := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || info.Mode().Perm() != 0o700 || int(sys.Uid) != os.Getuid() || int(sys.Gid) != os.Getgid() {
			t.Fatalf("new raft = %v uid=%d gid=%d, want dir 0700 %d:%d", info.Mode(), sys.Uid, sys.Gid, os.Getuid(), os.Getgid())
		}
		entries, err := os.ReadDir(raft)
		if err != nil || len(entries) != 0 {
			t.Fatalf("new raft entries = %v err=%v", entries, err)
		}
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("backup old data = %q", got)
		}
		if _, err := os.Lstat(oldPath); !os.IsNotExist(err) {
			t.Fatalf("old raft file still at original path: %v", err)
		}
		log := readResetVaultRulesCalls(t, calls)
		if !strings.Contains(log, "systemctl stop vault.service\n") || !strings.Contains(log, "pgrep -u "+strconv.Itoa(os.Getuid())+"\n") {
			t.Fatalf("replace did not stop and check processes:\n%s", log)
		}
		if strings.Contains(log, "systemctl start") || strings.Contains(log, "systemctl restart") {
			t.Fatalf("replace started Vault itself:\n%s", log)
		}
	})
	t.Run("missing parent refuses before moving", func(t *testing.T) {
		t.Parallel()
		helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
		base := mustResetVaultRulesTempDir(t)
		raft := filepath.Join(base, "missing", "raft")
		backup := raft + ".backup"
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "is not a directory or is a symbolic link") ||
			!strings.Contains(stderr, "nothing was moved and Vault stays stopped") {
			t.Fatalf("missing parent: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if _, err := os.Lstat(backup); !os.IsNotExist(err) {
			t.Fatalf("missing parent created backup: %v", err)
		}
	})
	t.Run("symlink raft leaf refuses", func(t *testing.T) {
		t.Parallel()
		helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
		base, raft, backup, _ := setupResetVaultRulesRaftFixture(t)
		victim := filepath.Join(base, "victim")
		if err := os.MkdirAll(victim, 0o700); err != nil {
			t.Fatalf("mkdir victim: %v", err)
		}
		victimFile := filepath.Join(victim, "keep.txt")
		if err := os.WriteFile(victimFile, []byte("keep\n"), 0o600); err != nil {
			t.Fatalf("write victim: %v", err)
		}
		if err := os.RemoveAll(raft); err != nil {
			t.Fatalf("remove raft: %v", err)
		}
		if err := os.Symlink(victim, raft); err != nil {
			t.Fatalf("symlink raft: %v", err)
		}
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "is no longer a directory of the Vault service user; nothing was moved") {
			t.Fatalf("symlink leaf: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		info, err := os.Lstat(raft)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("raft symlink changed: %v %v", info, err)
		}
		if _, err := os.Lstat(backup); !os.IsNotExist(err) {
			t.Fatalf("symlink leaf created backup: %v", err)
		}
		if got := mustRead(t, victimFile); got != "keep\n" {
			t.Fatalf("victim changed: %q", got)
		}
	})
	t.Run("regular file raft leaf refuses", func(t *testing.T) {
		t.Parallel()
		helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
		base, raft, backup, _ := setupResetVaultRulesRaftFixture(t)
		if err := os.RemoveAll(raft); err != nil {
			t.Fatalf("remove raft: %v", err)
		}
		if err := os.WriteFile(raft, []byte("not a dir\n"), 0o600); err != nil {
			t.Fatalf("write raft file: %v", err)
		}
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "is no longer a directory of the Vault service user; nothing was moved") {
			t.Fatalf("regular file leaf: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := mustRead(t, raft); got != "not a dir\n" {
			t.Fatalf("raft file changed: %q", got)
		}
		if _, err := os.Lstat(backup); !os.IsNotExist(err) {
			t.Fatalf("regular file leaf created backup: %v", err)
		}
	})
	t.Run("rename collision refuses", func(t *testing.T) {
		t.Parallel()
		helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
		base, raft, backup, oldPath := setupResetVaultRulesRaftFixture(t)
		if err := os.MkdirAll(backup, 0o700); err != nil {
			t.Fatalf("mkdir backup: %v", err)
		}
		sentinel := filepath.Join(backup, "sentinel.txt")
		if err := os.WriteFile(sentinel, []byte("sentinel\n"), 0o600); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "could not be moved to "+filepath.Base(backup)) ||
			!strings.Contains(stderr, "nothing was moved and Vault stays stopped") {
			t.Fatalf("rename collision: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := mustRead(t, oldPath); got != "old raft bytes\n" {
			t.Fatalf("rename collision changed old data: %q", got)
		}
		if got := mustRead(t, sentinel); got != "sentinel\n" {
			t.Fatalf("rename collision changed backup sentinel: %q", got)
		}
	})
	t.Run("dot dot path refuses", func(t *testing.T) {
		t.Parallel()
		helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
		base, raft, backup, oldPath := setupResetVaultRulesRaftFixture(t)
		xDir := filepath.Join(filepath.Dir(raft), "x")
		if err := os.MkdirAll(xDir, 0o755); err != nil {
			t.Fatalf("mkdir x: %v", err)
		}
		dotDotRaft := xDir + "/../raft"
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, dotDotRaft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "refusing raft path") ||
			!strings.Contains(stderr, "nothing was moved and Vault stays stopped") {
			t.Fatalf("dot dot path: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := mustRead(t, oldPath); got != "old raft bytes\n" {
			t.Fatalf("dot dot path changed raft data: %q", got)
		}
		if _, err := os.Lstat(backup); !os.IsNotExist(err) {
			t.Fatalf("dot dot path created backup: %v", err)
		}
	})
	t.Run("unexpected Python failure reports nothing moved", func(t *testing.T) {
		t.Parallel()
		helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
		base, raft, backup, oldPath := setupResetVaultRulesRaftFixture(t)
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		userName := "resetvaultrules-user-absent-" + strconv.Itoa(os.Getpid())
		groupName, group := readResetVaultRulesUserAndGroup(t)
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup, userName, group, env)
		if code != 1 || !strings.Contains(stderr, "the raft directory was not replaced (exit 1); nothing was moved and Vault stays stopped") {
			t.Fatalf("unexpected python failure (group %s): exit=%d stdout=%q stderr=%q", groupName, code, stdout, stderr)
		}
		if got := mustRead(t, oldPath); got != "old raft bytes\n" {
			t.Fatalf("unexpected python failure changed raft data: %q", got)
		}
		if _, err := os.Lstat(backup); !os.IsNotExist(err) {
			t.Fatalf("unexpected python failure created backup: %v", err)
		}
	})
}

func TestResetVaultRulesReplaceWithPythonStandIn(t *testing.T) {
	t.Parallel()
	setupResetVaultRulesPythonCase := func(t *testing.T, extra ...string) (string, string, string, string, string, string) {
		t.Helper()
		helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
		base, raft, backup, oldPath := setupResetVaultRulesRaftFixture(t)
		fakeBin := setupResetVaultRulesFakeBin(t)
		prelude, work := writeResetVaultRulesPythonWrapper(t, fakeBin, base)
		calls := filepath.Join(base, "calls")
		env := buildResetVaultRulesEnv(t, fakeBin,
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+calls,
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
			"RESET_RULES_PRELUDE="+prelude,
			"RESET_RULES_WORK="+work,
		)
		return helper, base, raft, backup, oldPath, calls + "\n" + strings.Join(env, "\x00")
	}
	splitResetVaultRulesPythonCase := func(t *testing.T, packed string) (string, []string) {
		t.Helper()
		parts := strings.SplitN(packed, "\n", 2)
		return parts[0], strings.Split(parts[1], "\x00")
	}
	t.Run("uses requested owner and group", func(t *testing.T) {
		t.Parallel()
		helper, base, raft, backup, _, packed := setupResetVaultRulesPythonCase(t)
		_, env := splitResetVaultRulesPythonCase(t, packed)
		events := filepath.Join(base, "events")
		env = overrideResetVaultRulesEnv(env,
			"RESET_RULES_FCHOWN_FAKE=1",
			"RESET_RULES_LEAF_UID=4242",
			"RESET_RULES_PYTHON_EVENTS="+events,
		)
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup, "4242", "4343", env)
		if code != 0 {
			t.Fatalf("replace with stand-in: exit=%d\n%s\n%s", code, stdout, stderr)
		}
		eventLog := mustRead(t, events)
		for _, want := range []string{"fchown 4242 4343\n", "fchmod 700\n"} {
			if !strings.Contains(eventLog, want) {
				t.Fatalf("python stand-in missing %q:\n%s", want, eventLog)
			}
		}
		info, err := os.Lstat(raft)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("new raft mode = %v err=%v", info, err)
		}
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("backup old data = %q", got)
		}
	})
	t.Run("mkdir collision after move reports backup", func(t *testing.T) {
		t.Parallel()
		helper, _, raft, backup, _, packed := setupResetVaultRulesPythonCase(t)
		_, env := splitResetVaultRulesPythonCase(t, packed)
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_MKDIR_EXISTS=1")
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "something created "+raft+" after the move") ||
			!strings.Contains(stderr, "the old data is in "+backup) || strings.Contains(stderr, "nothing was moved") {
			t.Fatalf("mkdir collision: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("mkdir collision lost backup: %q", got)
		}
		if _, err := os.Lstat(raft); !os.IsNotExist(err) {
			t.Fatalf("mkdir collision left raft path: %v", err)
		}
	})
	t.Run("extra entry after move reports replacement", func(t *testing.T) {
		t.Parallel()
		helper, _, raft, backup, _, packed := setupResetVaultRulesPythonCase(t)
		_, env := splitResetVaultRulesPythonCase(t, packed)
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_LISTDIR_EXTRA=1")
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "something replaced "+raft+" after the move") ||
			!strings.Contains(stderr, "the old data is in "+backup) || strings.Contains(stderr, "nothing was moved") {
			t.Fatalf("extra entry: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("extra entry lost backup: %q", got)
		}
	})
	t.Run("foreign owner after move reports replacement", func(t *testing.T) {
		t.Parallel()
		helper, _, raft, backup, _, packed := setupResetVaultRulesPythonCase(t)
		_, env := splitResetVaultRulesPythonCase(t, packed)
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_FSTAT_FOREIGN=1")
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "something replaced "+raft+" after the move") ||
			!strings.Contains(stderr, "the old data is in "+backup) || strings.Contains(stderr, "nothing was moved") {
			t.Fatalf("foreign owner: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("foreign owner lost backup: %q", got)
		}
	})
	t.Run("recreate error keeps backup and reports it", func(t *testing.T) {
		t.Parallel()
		helper, _, raft, backup, _, packed := setupResetVaultRulesPythonCase(t)
		_, env := splitResetVaultRulesPythonCase(t, packed)
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_FCHOWN_RAISE=1")
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "was not recreated after the move (injected fchown failure)") ||
			!strings.Contains(stderr, "the old data is in "+backup) || strings.Contains(stderr, "nothing was moved") {
			t.Fatalf("fchown failure: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("fchown failure lost backup: %q", got)
		}
	})
	t.Run("reopen error reports replacement", func(t *testing.T) {
		t.Parallel()
		helper, _, raft, backup, _, packed := setupResetVaultRulesPythonCase(t)
		_, env := splitResetVaultRulesPythonCase(t, packed)
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_OPEN_FAIL="+filepath.Base(raft))
		stdout, stderr, code := runResetVaultRulesReplace(t, helper, raft, backup,
			strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid()), env)
		if code != 1 || !strings.Contains(stderr, "something replaced "+raft+" after the move") ||
			!strings.Contains(stderr, "the old data is in "+backup) || strings.Contains(stderr, "nothing was moved") {
			t.Fatalf("open failure: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := mustRead(t, filepath.Join(backup, "raft.db")); got != "old raft bytes\n" {
			t.Fatalf("open failure lost backup: %q", got)
		}
	})
}

func TestResetVaultRulesRequireOwnedRaftDirectory(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	program := `require_vault_owned_raft_dir "$RESET_RULES_RAFT_TO_CHECK" "$RESET_RULES_OWNER_TO_USE" && echo accepted`
	setupResetVaultRulesOwned := func(t *testing.T) (string, string, string, []string) {
		t.Helper()
		base, raft, _, _ := setupResetVaultRulesRaftFixture(t)
		calls := filepath.Join(base, "calls")
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+calls,
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		return base, raft, calls, env
	}
	t.Run("accepts Vault-owned directory", func(t *testing.T) {
		t.Parallel()
		_, raft, _, env := setupResetVaultRulesOwned(t)
		username, _ := readResetVaultRulesUserAndGroup(t)
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_RAFT_TO_CHECK="+raft, "RESET_RULES_OWNER_TO_USE="+username)
		stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
		if code != 0 || stdout != "accepted\n" || stderr != "" {
			t.Fatalf("accept raft: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
	t.Run("refuses missing directory", func(t *testing.T) {
		t.Parallel()
		base, _, _, env := setupResetVaultRulesOwned(t)
		username, _ := readResetVaultRulesUserAndGroup(t)
		missing := filepath.Join(base, "missing-raft")
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_RAFT_TO_CHECK="+missing, "RESET_RULES_OWNER_TO_USE="+username)
		stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "is not an existing directory: "+missing) {
			t.Fatalf("missing raft: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
	t.Run("refuses another owner", func(t *testing.T) {
		t.Parallel()
		_, raft, _, env := setupResetVaultRulesOwned(t)
		username, _ := readResetVaultRulesUserAndGroup(t)
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_RAFT_TO_CHECK="+raft, "RESET_RULES_OWNER_TO_USE=other-vault-account")
		stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "belongs to "+username+", not to the Vault service user other-vault-account; refusing to move it") {
			t.Fatalf("other owner: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
	t.Run("refuses symbolic link", func(t *testing.T) {
		t.Parallel()
		base, raft, _, env := setupResetVaultRulesOwned(t)
		username, _ := readResetVaultRulesUserAndGroup(t)
		victim := filepath.Join(base, "victim-raft-dir")
		if err := os.MkdirAll(victim, 0o700); err != nil {
			t.Fatalf("mkdir victim: %v", err)
		}
		if err := os.RemoveAll(raft); err != nil {
			t.Fatalf("remove raft: %v", err)
		}
		if err := os.Symlink(victim, raft); err != nil {
			t.Fatalf("symlink raft: %v", err)
		}
		env = overrideResetVaultRulesEnv(env, "RESET_RULES_RAFT_TO_CHECK="+raft, "RESET_RULES_OWNER_TO_USE="+username)
		stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "Vault raft path is a symbolic link: "+raft) {
			t.Fatalf("raft link: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
}

func TestResetVaultRulesCheckerReportPreview(t *testing.T) {
	t.Parallel()
	t.Run("lists first five problems", func(t *testing.T) {
		scripts := resetHelperCheckout(t)
		helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
		for i := 0; i < 6; i++ {
			path := filepath.Join(scripts, fmt.Sprintf("w%d", i))
			if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o775); err != nil {
				t.Fatalf("write %s: %v", path, err)
			}
			if err := os.Chmod(path, 0o775); err != nil {
				t.Fatalf("chmod %s: %v", path, err)
			}
		}
		base := mustResetVaultRulesTempDir(t)
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		stdout, stderr, code := runResetVaultRulesShell(t, helper, "report_workload_auth_checker", "", env)
		if code != 0 || stdout != "" {
			t.Fatalf("report preview: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if got := strings.Count(stderr, "is writable by its group or others"); got != 5 {
			t.Fatalf("report preview listed %d problems, want 5:\n%s", got, stderr)
		}
		if strings.Contains(stderr, "w5 is writable") {
			t.Fatalf("report preview included sixth problem:\n%s", stderr)
		}
	})
	t.Run("directory checker is refused", func(t *testing.T) {
		scripts := resetHelperCheckout(t)
		helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
		checker := filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
		if err := os.Remove(checker); err != nil {
			t.Fatalf("remove checker: %v", err)
		}
		if err := os.Mkdir(checker, 0o755); err != nil {
			t.Fatalf("mkdir checker path: %v", err)
		}
		base := mustResetVaultRulesTempDir(t)
		env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
			"HOME="+filepath.Join(base, "home"),
			"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
			"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		)
		stdout, stderr, code := runResetVaultRulesShell(t, helper, "report_workload_auth_checker", "", env)
		if code != 0 || stdout != "" || !strings.Contains(stderr, "would be refused") || !strings.Contains(stderr, "is not an executable file") {
			t.Fatalf("directory checker report: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
}

func TestResetVaultRulesHelpAndUnknownArguments(t *testing.T) {
	t.Parallel()
	script := repoPath("scripts/remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
	)
	stdout, stderr, code := runResetVaultRulesScript(t, script, []string{"--help"}, "", env)
	if code != 0 || stderr != "" {
		t.Fatalf("help: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{
		"--dry-run", "--execute-reset", "--unseal-only", "--post-unseal-check",
		"--service-name <name>", "--vault-config-path <path>", "--vault-raft-path <path>",
		"--vault-addr <url>", "--vault-cacert <path>", "--workload-auth-checker <path>", "--help",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("help missing %q:\n%s", want, stdout)
		}
	}
	short, shortErr, shortCode := runResetVaultRulesScript(t, script, []string{"-h"}, "", env)
	if shortCode != 0 || shortErr != "" || short != stdout {
		t.Fatalf("-h: exit=%d err=%q same=%v", shortCode, shortErr, short == stdout)
	}
	stdout, stderr, code = runResetVaultRulesScript(t, script, []string{"--not-a-real-option"}, "", env)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "unknown argument: --not-a-real-option") || !strings.Contains(stderr, "Usage:") {
		t.Fatalf("unknown argument: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestResetVaultRulesDryRunToleratesFailedSystemctlAndVaultStatus(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	config := filepath.Join(base, "vault.hcl")
	ca := filepath.Join(base, "ca.pem")
	if err := os.WriteFile(ca, []byte("ca\n"), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	writeResetVaultRulesConfig(t, config, filepath.Join(base, "raft"), "https://dryfail.test:8200", ca)
	calls := filepath.Join(base, "calls")
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"RESET_RULES_SYSTEMCTL_FAIL=1",
		"RESET_RULES_VAULT_STATUS_DEFAULT=__FAIL__",
	)
	stdout, stderr, code := runResetVaultRulesMain(t, helper, []string{"--dry-run", "--vault-config-path", config}, "", "", env)
	if code != 0 {
		t.Fatalf("dry-run with failing systemctl/status: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Vault service state: unknown",
		"Vault service user/group: root:root",
		"Vault unit path: unknown",
		"Dry-run complete; no host mutation was performed.",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dry-run with failures missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "Vault status is unavailable from the CLI at https://dryfail.test:8200") {
		t.Fatalf("dry-run with failures missing status warning:\n%s", stderr)
	}
	log := readResetVaultRulesCalls(t, calls)
	for _, forbidden := range []string{"systemctl stop", "systemctl start", "systemctl restart", "vault operator", "date ", "sudo cat"} {
		if strings.Contains(log, forbidden) {
			t.Fatalf("dry-run with failures called %q:\n%s", forbidden, log)
		}
	}
}

func TestResetVaultRulesDryRunRefusesBroadRaftPath(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	config := filepath.Join(base, "vault.hcl")
	writeResetVaultRulesConfig(t, config, "/tmp", "https://broad.test:8200", filepath.Join(base, "ca.pem"))
	calls := filepath.Join(base, "calls")
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false}`,
		"RESET_RULES_SYSTEMCTL_ActiveState=active",
	)
	stdout, stderr, code := runResetVaultRulesMain(t, helper, []string{"--dry-run", "--vault-config-path", config}, "", "", env)
	if code != 1 || !strings.Contains(stderr, "refusing broad Vault raft path: /tmp") {
		t.Fatalf("dry-run broad raft path: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	log := readResetVaultRulesCalls(t, calls)
	for _, forbidden := range []string{"systemctl stop", "systemctl start", "systemctl restart", "vault operator", "date ", "sudo cat"} {
		if strings.Contains(log, forbidden) {
			t.Fatalf("dry-run broad raft path called %q:\n%s", forbidden, log)
		}
	}
}

func TestResetVaultRulesReadConfigSkipsUnreadableFile(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root can read a mode-000 file; this row needs a non-root user")
	}
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	config := filepath.Join(base, "unreadable.hcl")
	if err := os.WriteFile(config, []byte("secret\n"), 0o000); err != nil {
		t.Fatalf("write unreadable config: %v", err)
	}
	shadowRaft := filepath.Join(base, "shadow-raft")
	shadow := filepath.Join(base, "shadow.hcl")
	writeResetVaultRulesConfig(t, shadow, shadowRaft, "https://shadow-dry.test:8200", filepath.Join(base, "ca.pem"))
	calls := filepath.Join(base, "calls")
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+calls,
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
		"RESET_RULES_SUDO_N_TRUE_EXIT=0",
		"RESET_RULES_SHADOW_CONFIG="+shadow,
		"RESET_RULES_SYSTEMCTL_ActiveState=active",
		`RESET_RULES_VAULT_STATUS_1={"initialized":true,"sealed":false}`,
	)
	stdout, stderr, code := runResetVaultRulesMain(t, helper, []string{"--dry-run", "--vault-config-path", config}, "", "", env)
	if code != 0 {
		t.Fatalf("dry-run with unreadable config: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "Vault raft path detected: "+shadowRaft) ||
		!strings.Contains(stdout, "Vault CLI address: https://shadow-dry.test:8200") {
		t.Fatalf("dry-run did not read shadow config through sudo -n:\n%s", stdout)
	}
	log := readResetVaultRulesCalls(t, calls)
	if countResetVaultRulesLine(log, "sudo -n cat -- "+config) == 0 {
		t.Fatalf("dry-run did not skip unreadable config and use sudo -n cat:\n%s", log)
	}
	if countResetVaultRulesLine(log, "cat -- "+config) != 0 {
		t.Fatalf("dry-run read unreadable config directly:\n%s", log)
	}
}

func TestResetVaultRulesExecuteResetSplitsServiceIdentity(t *testing.T) {
	t.Parallel()
	f := setupResetVaultRulesMode(t)
	replaceLog := filepath.Join(f.base, "replace-args")
	env := overrideResetVaultRulesEnv(f.env,
		"RESET_RULES_SYSTEMCTL_ActiveState=inactive",
		"RESET_RULES_SYSTEMCTL_Group=resetvaultrules-group",
		"RESET_RULES_REPLACE_LOG="+replaceLog,
	)
	overrides := `require_tty() { :; }
replace_raft_directory() {
  printf '%s:%s\n' "$1" "$2" > "$RESET_RULES_REPLACE_LOG"
}`
	stdin := "RESET DISPOSABLE REMOTE ALPHA VAULT\n\n\n\n"
	stdout, stderr, code := runResetVaultRulesMain(t, f.helper, []string{"--execute-reset"}, overrides, stdin, env)
	if code != 0 {
		t.Fatalf("execute reset with replaced mover: exit=%d\n%s\n%s", code, stdout, stderr)
	}
	if got := mustRead(t, replaceLog); got != f.username+":resetvaultrules-group\n" {
		t.Fatalf("replace_raft_directory got %q, want %q", got, f.username+":resetvaultrules-group\n")
	}
}

func TestResetVaultRulesUnknownModeRefuses(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	base := mustResetVaultRulesTempDir(t)
	env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t),
		"HOME="+filepath.Join(base, "home"),
		"RESET_RULES_CALLS="+filepath.Join(base, "calls"),
		"RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t),
	)
	program := `MODE=unexpected
main`
	stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "unknown mode: unexpected") {
		t.Fatalf("unknown mode: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestResetVaultRulesRaftFolderGuessNeedsExactlyOneCandidate(t *testing.T) {
	t.Parallel()
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
	for name, tc := range map[string]struct {
		folders []string
		want    string
		warns   bool
	}{
		"none":          {},
		"one":           {folders: []string{"b/data/raft"}, want: "b/data/raft"},
		"two":           {folders: []string{"a/raft", "b/raft"}, warns: true},
		"one too deep":  {folders: []string{"a/x/y/raft"}},
		"two, one root": {folders: []string{"a/raft", "a/data/raft"}, warns: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base := mustResetVaultRulesTempDir(t)
			for _, folder := range tc.folders {
				if err := os.MkdirAll(filepath.Join(base, folder), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			env := buildResetVaultRulesEnv(t, setupResetVaultRulesFakeBin(t), "HOME="+base, "GUESS_BASE="+base,
				"RESET_RULES_CALLS="+filepath.Join(base, "calls"), "RESET_RULES_REAL_PYTHON3="+mustResetVaultRulesRealPython(t))
			program := `find() { /usr/bin/find "$@"; }
eval "$(declare -f detect_single_raft_directory_candidate |
  sed "s#/opt/vault /var/lib/vault /srv/vault#$GUESS_BASE/a $GUESS_BASE/b#")"
detect_single_raft_directory_candidate`
			stdout, stderr, code := runResetVaultRulesShell(t, helper, program, "", env)
			want := tc.want
			if want != "" {
				want = filepath.Join(base, want)
			}
			if code != 0 || stdout != want || strings.Contains(stderr, "multiple raft directory candidates") != tc.warns {
				t.Fatalf("exit=%d stdout=%q stderr=%q, want %q and a warning %v", code, stdout, stderr, want, tc.warns)
			}
		})
	}
}
