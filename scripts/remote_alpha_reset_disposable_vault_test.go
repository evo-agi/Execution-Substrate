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
		"--post-unseal-check",
		`backup_path="${VAULT_RAFT_PATH}.remote-alpha-reset-backup-${timestamp}"`,
		`sudo python3 -I - "${VAULT_RAFT_PATH}" "${backup_path##*/}" "${vault_user}" "${vault_group}"`,
		"os.O_NOFOLLOW",
		"os.rename(name, backup_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)",
		"os.mkdir(name, 0o700, dir_fd=parent_fd)",
		"os.fchown(new_fd, uid, gid)",
		`sudo pgrep -u "${vault_user}"`,
		`require_vault_owned_raft_dir "${VAULT_RAFT_PATH}" "${vault_user}"`,
		`""|"/"|"/var"|"/var/lib"|"/opt"|"/home"|"/etc"|"/usr"|"/tmp")`,
		`remote_alpha_vault_workload_auth_check.sh`,
		`sudo "${checker}"`,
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
		"--post-unseal-check",
		"Repo-supported workload-auth checker path for --post-unseal-check.",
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

// The helper runs on the host over SSH as the operator, so it looks for the
// workload-auth checker in the operator's own home ($HOME) and nowhere else:
// not in another account's home, and not across the file system when there
// is no home or the home is /.
func TestRemoteAlphaResetDisposableVaultFindsTheCheckerInTheOperatorsHome(t *testing.T) {
	scriptPath := filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh")
	source := mustRead(t, scriptPath)
	program := "set -euo pipefail\n" +
		"WORKLOAD_AUTH_CHECKER=\"${TEST_CHECKER:-}\"\n" +
		docSection(t, source, "DEFAULT_WORKLOAD_AUTH_CHECKER=", "\n") + "\n" +
		docSection(t, source, "detect_workload_auth_checker() {", "\n}\n") + "\n}\n" +
		"detect_workload_auth_checker\n"

	root := t.TempDir()
	fakeBin := t.TempDir()
	findCalls := filepath.Join(t.TempDir(), "find-calls")
	realFind, err := exec.LookPath("find")
	if err != nil {
		t.Fatal(err)
	}
	// The fake find records every search and runs the real one only inside
	// the test folder, so a search of / shows up as a call, not a disk walk.
	writeExecutable(t, fakeBin, "find", "#!/bin/sh\necho \"find $1\" >>\""+findCalls+"\"\ncase \"$1\" in \""+root+"\"/*) exec \""+realFind+"\" \"$@\" ;; esac\nexit 0\n")
	checker := func(home, relative string) string {
		path := filepath.Join(home, relative)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		writeExecutable(t, filepath.Dir(path), filepath.Base(path), "#!/bin/sh\nexit 0\n")
		return path
	}
	usual := filepath.Join(root, "usual")
	usualChecker := checker(usual, "Scripts/execution-substrate-remote-alpha-check/scripts/remote_alpha_vault_workload_auth_check.sh")
	clone := filepath.Join(root, "clone")
	cloneChecker := checker(clone, "work/es/scripts/remote_alpha_vault_workload_auth_check.sh")
	empty := filepath.Join(root, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	// Another account's home holds a checker in the usual place.
	checker(filepath.Join(root, "other"), "Scripts/execution-substrate-remote-alpha-check/scripts/remote_alpha_vault_workload_auth_check.sh")

	cases := []struct {
		name, home, given, want, wantFind string
		noHome                            bool
	}{
		{name: "usual place in the home", home: usual, want: usualChecker},
		{name: "a clone elsewhere in the home", home: clone, want: cloneChecker + "\n", wantFind: "find " + clone + "\n"},
		{name: "none in the home", home: empty, wantFind: "find " + empty + "\n"},
		{name: "home is the root folder", home: "/"},
		{name: "home is two slashes", home: "//"},
		{name: "home is empty", home: ""},
		{name: "no home", noHome: true},
		{name: "checker given", home: usual, given: cloneChecker, want: cloneChecker},
	}
	for _, tc := range cases {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			if err := os.RemoveAll(findCalls); err != nil {
				t.Fatal(err)
			}
			env := []string{"PATH=" + fakeBin + string(os.PathListSeparator) + os.Getenv("PATH"), "TEST_CHECKER=" + tc.given}
			if !tc.noHome {
				env = append(env, "HOME="+tc.home)
			}
			cmd := exec.Command("/bin/bash", "-c", program)
			cmd.Dir = root
			cmd.Env = env
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("detect_workload_auth_checker: %v\n%s", err, output)
			}
			if string(output) != tc.want {
				t.Fatalf("found %q, want %q", output, tc.want)
			}
			calls, err := os.ReadFile(findCalls)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if string(calls) != tc.wantFind {
				t.Fatalf("find calls %q, want %q", calls, tc.wantFind)
			}
		})
	}
}
