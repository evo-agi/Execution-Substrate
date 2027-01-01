package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoteAlphaResetDisposableVaultStaticSafety(t *testing.T) {
	t.Parallel()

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
		case strings.HasPrefix(trimmed, "vault "):
			t.Fatalf("the Vault CLI runs only through vault_cli, got %q", trimmed)
		case strings.HasPrefix(trimmed, "vault_cli operator init"):
			initCommands = append(initCommands, trimmed)
		case strings.HasPrefix(trimmed, "vault_cli operator unseal"):
			unsealCommands = append(unsealCommands, trimmed)
		}
	}
	if len(initCommands) == 0 {
		t.Fatal("reset helper has no static vault operator init invocation")
	}
	for _, command := range initCommands {
		if command != "vault_cli operator init -key-shares=1 -key-threshold=1" {
			t.Fatalf("vault operator init must not carry key/token material, got %q", command)
		}
	}
	if len(unsealCommands) == 0 {
		t.Fatal("reset helper has no static vault operator unseal invocation")
	}
	for _, command := range unsealCommands {
		if command != "vault_cli operator unseal" {
			t.Fatalf("vault operator unseal must not carry key/token material, got %q", command)
		}
	}
}

func TestRemoteAlphaResetDisposableVaultHelpDocumentsSafeModes(t *testing.T) {
	t.Parallel()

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
	t.Parallel()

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

// The helper takes Vault's address from the environment, then from Vault's
// configuration, and otherwise uses the local default. It says nothing else.
func TestRemoteAlphaResetDisposableVaultFindsTheAddress(t *testing.T) {
	helper := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh")
	const storage = "storage \"raft\" {\n  path = \"/opt/vault/raft\"\n}\n"
	for _, tc := range []struct{ name, config, address, want string }{
		{"given", storage + "api_addr = \"https://vault.example:8200\"\n", "https://given.example:8200", "https://given.example:8200"},
		{"from the configuration", storage + "api_addr = \"https://vault.example:8200\"\n", "", "https://vault.example:8200"},
		{"neither", storage, "", "https://127.0.0.1:8200"},
	} {
		config := filepath.Join(t.TempDir(), "vault.hcl")
		writeFile(t, config, []byte(tc.config), 0o644)
		// Sourcing the helper runs none of it.
		cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\nsource \"$1\"\ndetect_vault_addr false", "bash", helper)
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "REMOTE_ALPHA_VAULT_CONFIG_PATH=" + config, "VAULT_ADDR=" + tc.address}
		if output, err := cmd.CombinedOutput(); err != nil || string(output) != tc.want {
			t.Errorf("%s: %v, %q, want %q", tc.name, err, output, tc.want)
		}
	}
}
