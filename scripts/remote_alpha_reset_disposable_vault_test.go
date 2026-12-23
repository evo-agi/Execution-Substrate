package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteAlphaResetDisposableVaultStaticSafety(t *testing.T) {
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh")
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("reset helper missing: %v", err)
	}
	if got, forbidden := filepath.Base(scriptPath), "remote_alpha_operator.sh"; got == forbidden {
		t.Fatalf("reset helper must not be the future operator facade path %q", forbidden)
	}

	source := mustRead(t, scriptPath)
	assertContainsAll(t, "reset helper source", source,
		"set +x",
		"umask 077",
		`MODE="dry-run"`,
		`CONFIRMATION_PHRASE="RESET DISPOSABLE REMOTE ALPHA VAULT"`,
		"--execute-reset",
		"--unseal-only",
		`backup_path="${VAULT_RAFT_PATH}.remote-alpha-reset-backup-${timestamp}"`,
		`sudo python3 -I - "${VAULT_RAFT_PATH}" "${backup_path##*/}" "${vault_user}" "${vault_group}"`,
		"os.O_NOFOLLOW",
		"os.rename(name, backup_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)",
		"os.mkdir(name, 0o700, dir_fd=parent_fd)",
		"os.fchown(new_fd, uid, gid)",
		`sudo pgrep -u "${vault_user}"`,
		`require_vault_owned_raft_dir "${VAULT_RAFT_PATH}" "${vault_user}"`,
		`""|"/"|"/var"|"/var/lib"|"/opt"|"/home"|"/etc"|"/usr"|"/tmp")`,
	)

	for _, forbidden := range []string{
		"--root-token",
		"--unseal-key",
		"--client-token",
		"--vault-token",
		"--api-key",
		"--jwt-svid",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("reset helper must not accept secret-bearing flag %q", forbidden)
		}
	}

	assertContainsNone(t, "reset helper source", source,
		`rm -rf -- "${VAULT_RAFT_PATH}"`,
		// RT-2: install -d changes the owner and mode of whatever a planted
		// link points at, and by-name mv, mkdir and chown follow a link the
		// Vault account plants above the raft directory (audit 03, A03-1).
		"install -d",
		"sudo mv ",
		"sudo mkdir ",
		"sudo chown ",
		"vault auth enable",
		"vault secrets enable",
		"vault policy write",
		"vault kv put",
		"vault write auth/",
		"vault write proof-secrets",
	)

	var initCommands []string
	var unsealCommands []string
	for _, line := range strings.Split(source, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "vault operator init"):
			initCommands = append(initCommands, trimmed)
		case strings.HasPrefix(trimmed, "vault operator unseal"):
			unsealCommands = append(unsealCommands, trimmed)
		}
	}
	if len(initCommands) == 0 {
		t.Fatal("reset helper has no static vault operator init invocation")
	}
	for _, command := range initCommands {
		if command != "vault operator init -key-shares=1 -key-threshold=1" {
			t.Fatalf("vault operator init must not carry key/token material, got %q", command)
		}
	}
	if len(unsealCommands) == 0 {
		t.Fatal("reset helper has no static vault operator unseal invocation")
	}
	for _, command := range unsealCommands {
		if command != "vault operator unseal" {
			t.Fatalf("vault operator unseal must not carry key/token material, got %q", command)
		}
	}
}

func TestRemoteAlphaResetDisposableVaultHelpDocumentsSafeModes(t *testing.T) {
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh")
	cmd := exec.Command("/bin/bash", scriptPath, "--help")
	cmd.Dir = executionSubstrateRepoRoot
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--help failed: %v\n%s", err, output)
	}

	help := compactText(string(output))
	assertContainsAll(t, "reset helper help", help,
		"Read-only checks only. This is the default.",
		"--execute-reset",
		"--unseal-only",
		"it must not be used as production Vault lifecycle automation",
	)
	assertContainsNone(t, "reset helper help", help,
		"--root-token",
		"--unseal-key",
		"--client-token",
		"--vault-token",
		"--api-key",
		"--jwt-svid",
	)
}

func TestRemoteAlphaResetDisposableVaultPrintsMacRefreshCommandOnly(t *testing.T) {
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh")
	source := mustRead(t, scriptPath)
	section := docSection(t, source, "print_mac_refresh_command() {", "\n}\n\nmain() {")

	assertContainsAll(t, "reset helper Mac refresh printer", section,
		"cat <<'EOF'",
		"After this script completes, run these commands on the Mac:",
		`cd "$HOME/Repositories/Infrastructure Manager"`,
		"PYTHONPATH=src python3 -m infra_manager.cli remote-alpha-live-refresh",
		`--profile-dir ".out/remote-alpha-m75q"`,
		"--ssh-alias host_to_remote_linux_m75q",
	)
}

// TestRemoteAlphaResetDisposableVaultWithVaultSwitchedOff: the steps that
// start Vault refuse one that is switched off, before they change anything,
// and the dry run says so. A Vault that stopped by itself is started as
// before.
func TestRemoteAlphaResetDisposableVaultWithVaultSwitchedOff(t *testing.T) {
	helper := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh")
	fakeBin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	writeExecutable(t, fakeBin, "systemctl", `#!/bin/sh
case "$*" in
  "show vault.service --property=ActiveState --value --no-pager") echo "$FAKE_ACTIVE" ;;
  "show vault.service --property=UnitFileState --value --no-pager") echo "$FAKE_ENABLED" ;;
esac
`)
	for _, name := range []string{"vault", "sudo", "pgrep"} {
		writeExecutable(t, fakeBin, name, "#!/bin/sh\necho \""+name+" $*\" >>\""+calls+"\"\nexit 1\n")
	}
	path := "PATH=" + fakeBin + string(os.PathListSeparator) + os.Getenv("PATH")
	config := filepath.Join(t.TempDir(), "vault.hcl")
	writeFile(t, config, []byte("storage \"raft\" {\n  path = \"/opt/vault/raft\"\n}\n"), 0o644)
	run := func(program, active, enabled string) (output, called string) {
		t.Helper()
		if err := os.RemoveAll(calls); err != nil {
			t.Fatal(err)
		}
		// Sourcing the helper runs none of it.
		cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\nsource \"$1\"\nrequire_tty() { :; }\nwait_for_vault_status() { die 'the fake Vault does not start'; }\n"+program, "bash", helper)
		cmd.Dir = t.TempDir()
		cmd.Env = []string{path, "HOME=" + t.TempDir(), "REMOTE_ALPHA_VAULT_CONFIG_PATH=" + config, "VAULT_ADDR=https://127.0.0.1:8200", "FAKE_ACTIVE=" + active, "FAKE_ENABLED=" + enabled}
		text, runErr := cmd.CombinedOutput()
		output = string(text)
		if (runErr == nil) != (program == "dry_run") {
			t.Fatalf("%s with Vault %s and %s: %v\n%s", program, active, enabled, runErr, output)
		}
		data, err := os.ReadFile(calls)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return output, string(data)
	}

	for _, step := range []string{"run_unseal_only", "run_execute_reset"} {
		output, called := run(step, "inactive", "disabled")
		if !strings.Contains(output, "vault.service is switched off; run sudo scripts/remote_alpha_identity_services.sh on --apply first") || called != "" {
			t.Errorf("%s with Vault switched off ran %q and says\n%s", step, called, output)
		}
	}
	for _, state := range [][2]string{{"inactive", "enabled"}, {"failed", "disabled"}} {
		output, called := run("run_unseal_only", state[0], state[1])
		if strings.Contains(output, "switched off") || !strings.Contains(called, "sudo systemctl start vault.service\n") {
			t.Errorf("--unseal-only with Vault %s and %s ran %q and says\n%s", state[0], state[1], called, output)
		}
	}

	if output, _ := run("dry_run", "inactive", "disabled"); !strings.Contains(output, "Vault service state: switched off; sudo scripts/remote_alpha_identity_services.sh on --apply switches it on\n") {
		t.Errorf("the dry run with Vault switched off says\n%s", output)
	}
	if output, _ := run("dry_run", "inactive", "enabled"); !strings.Contains(output, "Vault service state: inactive\n") {
		t.Errorf("the dry run with Vault stopped says\n%s", output)
	}
}
