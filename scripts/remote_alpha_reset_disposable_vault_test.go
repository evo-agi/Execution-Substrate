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
		"Repo-supported workload-auth checker path for --post-unseal-check. Defaults to the one in the checkout that holds this helper. Refused unless only root and you can change its scripts folder.",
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

// resetHelperCheckout builds a minimal ES checkout below a fresh folder: the
// reset helper and the workload-auth checker in scripts/, and the file the
// checker sources in scripts/internal/. Every folder on the way is 0755 and
// owned by this user, whatever the umask, so it passes the checker check
// unless a test changes something. It returns the scripts folder.
func resetHelperCheckout(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	scripts := filepath.Join(root, "es", "scripts")
	if err := os.MkdirAll(filepath.Join(scripts, "internal"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(root, "es"), scripts, filepath.Join(scripts, "internal")} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	helper := mustRead(t, filepath.Join(executionSubstrateRepoRoot, "scripts", "remote_alpha_reset_disposable_vault.sh"))
	for path, content := range map[string]string{
		filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh"):                helper,
		filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh"):             "#!/bin/sh\necho checker ran\n",
		filepath.Join(scripts, "internal", "remote_alpha_vault_workload_auth_check.sh"): "true\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return scripts
}

// runResetHelperFunctions sources the reset helper at helper (which runs
// none of it) and then runs program, with env added to a PATH that starts
// with a fake find. It returns the output, whether it succeeded, and the
// searches the fake find saw: the helper must never search.
func runResetHelperFunctions(t *testing.T, helper, program string, env ...string) (string, bool, string) {
	t.Helper()
	fakeBin := t.TempDir()
	findCalls := filepath.Join(t.TempDir(), "find-calls")
	writeExecutable(t, fakeBin, "find", "#!/bin/sh\necho \"find $*\" >>\""+findCalls+"\"\nexit 0\n")
	cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\nsource \"$1\"\n"+program, "bash", helper)
	cmd.Dir = t.TempDir()
	cmd.Env = append([]string{"PATH=" + fakeBin + string(os.PathListSeparator) + os.Getenv("PATH")}, env...)
	output, err := cmd.CombinedOutput()
	calls, readErr := os.ReadFile(findCalls)
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	return string(output), err == nil, string(calls)
}

// The checker that --post-unseal-check runs with sudo comes from the checkout
// that holds the helper, or from --workload-auth-checker; it is never looked
// for in $HOME or anywhere else, whatever $HOME is (audit 02 of PR #121,
// F-1: "/." searched the whole disk and "/tmp" found a planted file).
func TestRemoteAlphaResetDisposableVaultTakesTheCheckerFromItsCheckout(t *testing.T) {
	scripts := resetHelperCheckout(t)
	helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
	ownChecker := filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")

	// A home that holds checkers where the helper used to look for one, and
	// a staging folder that holds the helper alone, as the Mac routes stage it.
	home := t.TempDir()
	for _, rel := range []string{
		"Scripts/execution-substrate-remote-alpha-check/scripts/remote_alpha_vault_workload_auth_check.sh",
		"planted/scripts/remote_alpha_vault_workload_auth_check.sh",
	} {
		dir := filepath.Dir(filepath.Join(home, rel))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeExecutable(t, dir, filepath.Base(rel), "#!/bin/sh\necho planted\n")
	}
	stage := t.TempDir()
	writeExecutable(t, stage, "remote_alpha_reset_disposable_vault.sh", mustRead(t, helper))
	staged := filepath.Join(stage, "remote_alpha_reset_disposable_vault.sh")
	given := filepath.Join(resetHelperCheckout(t), "remote_alpha_vault_workload_auth_check.sh")
	// A checkout reached through a symbolic link: the default is the
	// physical path, which is the one checked and run.
	linkedCheckout := filepath.Join(t.TempDir(), "es")
	if err := os.Symlink(filepath.Dir(scripts), linkedCheckout); err != nil {
		t.Fatal(err)
	}
	linkedHelper := filepath.Join(linkedCheckout, "scripts", "remote_alpha_reset_disposable_vault.sh")
	// A given checker named with "..", relative to the working folder, or
	// through a symbolic link is resolved before the check, and the resolved
	// path is what the check validates and what sudo gets (check 02 of PR
	// #121, C02-1: the name as given ran another account's file).
	givenDotDot := filepath.Dir(given) + "/internal/../remote_alpha_vault_workload_auth_check.sh"
	work := t.TempDir()
	givenRelative, err := filepath.Rel(work, given)
	if err != nil {
		t.Fatal(err)
	}
	givenLink := filepath.Join(t.TempDir(), "es")
	if err := os.Symlink(filepath.Dir(filepath.Dir(given)), givenLink); err != nil {
		t.Fatal(err)
	}
	// The checker's own file name a link (check 03 of PR #121, N03-2).
	givenFileLink := filepath.Join(t.TempDir(), "checker")
	if err := os.Symlink(given, givenFileLink); err != nil {
		t.Fatal(err)
	}

	const both = "cd \"${WORK:-.}\"; detect_workload_auth_checker; echo; require_safe_workload_auth_checker; echo"
	cases := []struct {
		name, helper string
		env          []string
		want         string
		wantRefusal  string
	}{
		{name: "checkout", helper: helper, env: []string{"HOME=" + home}, want: ownChecker + "\n" + ownChecker + "\n"},
		{name: "home is /.", helper: helper, env: []string{"HOME=/."}, want: ownChecker + "\n" + ownChecker + "\n"},
		{name: "home is /tmp", helper: helper, env: []string{"HOME=/tmp"}, want: ownChecker + "\n" + ownChecker + "\n"},
		{name: "no home", helper: helper, want: ownChecker + "\n" + ownChecker + "\n"},
		{name: "checkout behind a symbolic link", helper: linkedHelper, env: []string{"HOME=" + home}, want: ownChecker + "\n" + ownChecker + "\n"},
		{name: "given checker wins", helper: helper, env: []string{"HOME=" + home, "REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER=" + given}, want: given + "\n" + given + "\n"},
		{name: "given checker with ..", helper: helper, env: []string{"REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER=" + givenDotDot}, want: given + "\n" + given + "\n"},
		{name: "given checker relative to the working folder", helper: helper, env: []string{"WORK=" + work, "REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER=" + givenRelative}, want: given + "\n" + given + "\n"},
		{name: "given checker through a symbolic link", helper: helper, env: []string{"REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER=" + filepath.Join(givenLink, "scripts", "remote_alpha_vault_workload_auth_check.sh")}, want: given + "\n" + given + "\n"},
		{name: "given checker that is a symbolic link", helper: helper, env: []string{"REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER=" + givenFileLink}, want: given + "\n" + given + "\n"},
		{name: "staged alone", helper: staged, env: []string{"HOME=" + home}, wantRefusal: "--post-unseal-check: no workload-auth checker at " + filepath.Join(stage, "remote_alpha_vault_workload_auth_check.sh") + "; pass --workload-auth-checker"},
		{name: "staged alone, home is /.", helper: staged, env: []string{"HOME=/."}, wantRefusal: "--post-unseal-check: no workload-auth checker at "},
	}
	for _, tc := range cases {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			output, ok, finds := runResetHelperFunctions(t, tc.helper, both, tc.env...)
			if finds != "" {
				t.Fatalf("the helper searched for the checker: %q", finds)
			}
			if strings.Contains(output, home) && !strings.Contains(tc.name, "staged") {
				t.Fatalf("the helper took a checker from the home:\n%s", output)
			}
			if tc.wantRefusal != "" {
				if ok || !strings.Contains(output, tc.wantRefusal) {
					t.Fatalf("got ok=%v\n%s\nwant a refusal with %q", ok, output, tc.wantRefusal)
				}
				if strings.Contains(output, "planted") || strings.Contains(output, filepath.Join(home, "Scripts")) {
					t.Fatalf("the refusal names a checker from the home:\n%s", output)
				}
				return
			}
			if !ok || output != tc.want {
				t.Fatalf("got ok=%v %q, want %q", ok, output, tc.want)
			}
		})
	}

	// Read from standard input the helper has no checkout, so no default.
	cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\nsource /dev/stdin\nrequire_safe_workload_auth_checker")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
	cmd.Stdin = strings.NewReader(mustRead(t, helper))
	output, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "--post-unseal-check: this helper is not in an ES checkout; pass --workload-auth-checker") {
		t.Fatalf("helper read from standard input: err=%v\n%s", err, output)
	}
}

// The helper runs the checker with sudo only when nobody but root and the
// operator can change the scripts folder that holds it, which the checker
// sources from: the root helpers' checkout check.
func TestRemoteAlphaResetDisposableVaultRefusesACheckerOthersCanChange(t *testing.T) {
	type change func(t *testing.T, scripts string) (checker string)
	chmod := func(rel string, mode os.FileMode) change {
		return func(t *testing.T, scripts string) string {
			if err := os.Chmod(filepath.Join(scripts, rel), mode); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
		}
	}
	mkdir := func(rel string, mode os.FileMode) change {
		return func(t *testing.T, scripts string) string {
			dir := filepath.Join(scripts, rel)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			return filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
		}
	}
	// In want, {root} stands for the folder that holds the checkout (two
	// folders above the scripts folder). With resolves, the check refuses the
	// name as given but the helper resolves it first and accepts the result.
	type row struct {
		name     string
		change   change
		want     string
		resolves bool
	}
	cases := []row{
		{name: "nobody else can change it", change: chmod(".", 0o755)},
		{name: "checker writable by its group", change: chmod("remote_alpha_vault_workload_auth_check.sh", 0o775), want: "remote_alpha_vault_workload_auth_check.sh is writable by its group or others (0775)"},
		{name: "sourced file writable by others", change: chmod("internal/remote_alpha_vault_workload_auth_check.sh", 0o757), want: "internal/remote_alpha_vault_workload_auth_check.sh is writable by its group or others (0757)"},
		{name: "scripts folder writable by its group", change: chmod(".", 0o775), want: "scripts is writable by its group or others (0775)"},
		{name: "folder above writable by others", change: chmod("..", 0o777), want: "es is writable by its group or others (0777) without the sticky bit"},
		{name: "folder above writable by its group", change: chmod("..", 0o775), want: "es is writable by its group or others (0775) without the sticky bit"},
		{name: "folder above writable only by others", change: chmod("..", 0o757), want: "es is writable by its group or others (0757) without the sticky bit"},
		{name: "folder two above writable by its group", change: chmod("../..", 0o775), want: "{root} is writable by its group or others (0775) without the sticky bit"},
		{name: "folder above shared with the sticky bit", change: chmod("..", 0o777|os.ModeSticky)},
		{name: "shared sticky folder in the scripts folder", change: mkdir("internal/shared", 0o777|os.ModeSticky), want: "internal/shared is writable by its group or others (1777)"},
		{name: "checker not executable", change: chmod("remote_alpha_vault_workload_auth_check.sh", 0o644), want: "remote_alpha_vault_workload_auth_check.sh is not an executable file"},
		{name: "symbolic link in the folder", change: func(t *testing.T, scripts string) string {
			if err := os.Symlink("/bin/sh", filepath.Join(scripts, "internal", "link")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
		}, want: "internal/link is a symbolic link"},
		{name: "pipe in the folder", change: func(t *testing.T, scripts string) string {
			fifo := exec.Command("mkfifo", filepath.Join(scripts, "internal", "pipe"))
			fifo.Dir = scripts
			if output, err := fifo.CombinedOutput(); err != nil {
				t.Fatalf("mkfifo: %v\n%s", err, output)
			}
			return filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
		}, want: "internal/pipe is neither a folder nor a regular file"},
		{name: "reached through a symbolic link", change: func(t *testing.T, scripts string) string {
			link := filepath.Join(filepath.Dir(scripts), "linked")
			if err := os.Symlink(scripts, link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "remote_alpha_vault_workload_auth_check.sh")
		}, want: "linked/remote_alpha_vault_workload_auth_check.sh is reached through a symbolic link", resolves: true},
		{name: "not in a scripts folder", change: func(t *testing.T, scripts string) string {
			writeExecutable(t, filepath.Join(scripts, "internal"), "check.sh", "#!/bin/sh\n")
			return filepath.Join(scripts, "internal", "check.sh")
		}, want: "internal/check.sh is not in a checkout's scripts folder, whose files it sources"},
	}
	if os.Geteuid() == 0 {
		// Only root can give a file to another account; as anyone else these
		// rows cannot be built, and the rows above still run.
		chown := func(rel string) change {
			return func(t *testing.T, scripts string) string {
				if err := os.Lchown(filepath.Join(scripts, rel), 65534, 65534); err != nil {
					t.Fatal(err)
				}
				return filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
			}
		}
		cases = append(cases,
			row{name: "sourced file of another account", change: chown("internal/remote_alpha_vault_workload_auth_check.sh"), want: "internal/remote_alpha_vault_workload_auth_check.sh belongs to uid 65534"},
			row{name: "folder in the scripts folder of another account", change: chown("internal"), want: "internal belongs to uid 65534"},
			row{name: "folder above of another account", change: chown(".."), want: "es belongs to uid 65534"},
		)
	} else {
		// Root reads every folder; as anyone else a folder the walk cannot
		// read is a problem, since what it holds goes unchecked.
		cases = append(cases,
			row{name: "unreadable folder in the scripts folder", change: mkdir("internal/private", 0), want: "internal/private: Permission denied"},
		)
	}
	for _, tc := range cases {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			scripts := resetHelperCheckout(t)
			checker := tc.change(t, scripts)
			want := strings.ReplaceAll(tc.want, "{root}", filepath.Dir(filepath.Dir(scripts)))
			helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
			output, ok, _ := runResetHelperFunctions(t, helper, "workload_auth_checker_problems \"$CHECKER\"", "CHECKER="+checker)
			if want == "" {
				if !ok || output != "" {
					t.Fatalf("got ok=%v\n%s\nwant no problem", ok, output)
				}
				return
			}
			if ok || !strings.Contains(output, want) {
				t.Fatalf("got ok=%v\n%s\nwant a problem with %q", ok, output, want)
			}
			refusal, refused, _ := runResetHelperFunctions(t, helper, "require_safe_workload_auth_checker", "REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER="+checker)
			if tc.resolves {
				if physical := filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh"); !refused || refusal != physical {
					t.Fatalf("require_safe_workload_auth_checker: ok=%v %q, want the resolved %q", refused, refusal, physical)
				}
				return
			}
			// The refusal that stops the helper carries the problem and the fix.
			if refused || !strings.Contains(refusal, "--post-unseal-check: refusing to run "+checker+" with sudo, someone other than root and ") ||
				!strings.Contains(refusal, want) || !strings.Contains(refusal, "take group and other write off every file and folder in the checkout, and keep it in folders only root and you can change") {
				t.Fatalf("require_safe_workload_auth_checker: ok=%v\n%s", refused, refusal)
			}
		})
	}
}

// --post-unseal-check refuses an unsafe checker before the helper touches
// Vault or systemd, and the post-unseal step runs only a checker that passed,
// through sudo.
func TestRemoteAlphaResetDisposableVaultChecksTheCheckerBeforeAnything(t *testing.T) {
	scripts := resetHelperCheckout(t)
	helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
	checker := filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
	fakeBin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	for _, name := range []string{"systemctl", "vault", "sudo"} {
		writeExecutable(t, fakeBin, name, "#!/bin/sh\necho \""+name+" $*\" >>\""+calls+"\"\n")
	}
	path := "PATH=" + fakeBin + string(os.PathListSeparator) + os.Getenv("PATH")
	readCalls := func() string {
		data, err := os.ReadFile(calls)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.RemoveAll(calls); err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	if err := os.Chmod(checker, 0o775); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"--unseal-only", "--execute-reset", "--dry-run"} {
		cmd := exec.Command("/bin/bash", helper, mode, "--post-unseal-check")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{path, "HOME=" + t.TempDir()}
		output, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "--post-unseal-check: refusing to run "+checker+" with sudo") {
			t.Fatalf("%s --post-unseal-check with a group-writable checker: err=%v\n%s", mode, err, output)
		}
		if got := readCalls(); got != "" {
			t.Fatalf("%s ran commands before refusing the checker:\n%s", mode, got)
		}
	}
	// The post-unseal step runs only the checker this run resolved and
	// checked before anything changed, never one named in the environment.
	output, ok, _ := runResetHelperFunctions(t, helper, "POST_UNSEAL_CHECK=true; run_post_unseal_check_if_requested", path, "RESOLVED_WORKLOAD_AUTH_CHECKER="+checker)
	if got := readCalls(); ok || got != "" || !strings.Contains(output, "--post-unseal-check: the workload-auth checker was not checked before the reset") {
		t.Fatalf("post-unseal step without the run's check: ok=%v calls %q\n%s", ok, got, output)
	}
	const run = "POST_UNSEAL_CHECK=true; require_safe_workload_auth_checker >/dev/null; run_post_unseal_check_if_requested"
	output, ok, _ = runResetHelperFunctions(t, helper, run, path)
	if ok || readCalls() != "" {
		t.Fatalf("post-unseal step with a group-writable checker: ok=%v\n%s", ok, output)
	}

	if err := os.Chmod(checker, 0o755); err != nil {
		t.Fatal(err)
	}
	output, ok, _ = runResetHelperFunctions(t, helper, run, path)
	if got := readCalls(); !ok || got != "sudo "+checker+"\n" {
		t.Fatalf("post-unseal step with a safe checker: ok=%v calls %q\n%s", ok, got, output)
	}

	// A checker someone else can change by the post-unseal step is refused
	// then: the step checks the resolved path again before sudo.
	output, ok, _ = runResetHelperFunctions(t, helper, "POST_UNSEAL_CHECK=true; require_safe_workload_auth_checker >/dev/null; chmod g+w \"$CHECKER\"; run_post_unseal_check_if_requested", path, "CHECKER="+checker)
	if got := readCalls(); ok || got != "" || !strings.Contains(output, "--post-unseal-check: refusing to run "+checker+" with sudo") {
		t.Fatalf("post-unseal step with a checker made group-writable after the run's check: ok=%v calls %q\n%s", ok, got, output)
	}
	if err := os.Chmod(checker, 0o755); err != nil {
		t.Fatal(err)
	}

	// sudo gets the resolved path, never the name as given.
	work := t.TempDir()
	relative, err := filepath.Rel(work, checker)
	if err != nil {
		t.Fatal(err)
	}
	for _, given := range []string{scripts + "/internal/../remote_alpha_vault_workload_auth_check.sh", relative} {
		output, ok, _ = runResetHelperFunctions(t, helper, "cd \"$WORK\"; "+run, path, "WORK="+work, "REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER="+given)
		if got := readCalls(); !ok || got != "sudo "+checker+"\n" {
			t.Fatalf("post-unseal step with the checker given as %q: ok=%v calls %q\n%s", given, ok, got, output)
		}
	}

	// sudo gets the path the run's check validated, even when the name as
	// given resolves elsewhere afterwards: a link to the checkout moves to
	// another safe checkout right after the check validates it, or, in a
	// run of main, between its check and the post-unseal step (check 03 of
	// PR #121, C03-1: a second resolution ran the other account's file as
	// root).
	other := resetHelperCheckout(t)
	link := filepath.Join(t.TempDir(), "es")
	linked := []string{path, "LINK=" + link, "FIRST=" + filepath.Dir(scripts), "OTHER=" + filepath.Dir(other),
		"REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER=" + filepath.Join(link, "scripts", "remote_alpha_vault_workload_auth_check.sh")}
	for name, program := range map[string]string{
		"right after the check": `ln -sfn "$FIRST" "$LINK"
eval "checked_$(declare -f workload_auth_checker_problems)"
workload_auth_checker_problems() { checked_workload_auth_checker_problems "$@" || return; ln -sfn "$OTHER" "$LINK"; }
` + run,
		"between main's check and the post-unseal step": `ln -sfn "$FIRST" "$LINK"
run_unseal_only() { ln -sfn "$OTHER" "$LINK"; run_post_unseal_check_if_requested; }
main --unseal-only --post-unseal-check`,
	} {
		output, ok, _ = runResetHelperFunctions(t, helper, program, linked...)
		if got := readCalls(); !ok || got != "sudo "+checker+"\n" {
			t.Fatalf("link to the checkout moved %s: ok=%v calls %q, want sudo %s\n%s", name, ok, got, checker, output)
		}
		if target, err := os.Readlink(link); err != nil || target != filepath.Dir(other) {
			t.Fatalf("link to the checkout moved %s: the link points at %q (%v), want the other checkout", name, target, err)
		}
	}

	// The check right before sudo looks at the file sudo would run: the
	// link moves to the other safe checkout and the first checkout's
	// checker becomes group-writable, so the step refuses that checker
	// (check 04 of PR #121, N04-1: a re-check of a fresh resolution passed).
	output, ok, _ = runResetHelperFunctions(t, helper, `ln -sfn "$FIRST" "$LINK"
run_unseal_only() { ln -sfn "$OTHER" "$LINK"; chmod g+w "$FIRST/scripts/remote_alpha_vault_workload_auth_check.sh"; run_post_unseal_check_if_requested; }
main --unseal-only --post-unseal-check`, linked...)
	if err := os.Chmod(checker, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := readCalls(); ok || got != "" || !strings.Contains(output, "--post-unseal-check: refusing to run "+checker+" with sudo") {
		t.Fatalf("checker weakened and link moved between main's check and the post-unseal step: ok=%v calls %q, want a refusal of %s\n%s", ok, got, checker, output)
	}
}

// A folder above the checkout that the check cannot look at counts as a
// problem, so the check never passes on a folder it did not see. Another
// account that owns a folder above can rename it away and back while the
// check runs (check 04 of PR #121, C04-1: with that error ignored, the check
// passed 7 times in 900 such races). A python3 in front of the real one makes
// lstat fail for one folder above, as that race does.
// TestRemoteAlphaResetDisposableVaultWithVaultSwitchedOff: the steps that
// start Vault refuse one that is switched off, before they change anything,
// and the dry run says so. A Vault that stopped by itself is started as
// before.
func TestRemoteAlphaResetDisposableVaultWithVaultSwitchedOff(t *testing.T) {
	helper := filepath.Join(resetHelperCheckout(t), "remote_alpha_reset_disposable_vault.sh")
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
		output, ok, _ := runResetHelperFunctions(t, helper, "require_tty() { :; }\nwait_for_vault_status() { die 'the fake Vault does not start'; }\n"+program,
			path, "HOME="+t.TempDir(), "REMOTE_ALPHA_VAULT_CONFIG_PATH="+config, "VAULT_ADDR=https://127.0.0.1:8200", "FAKE_ACTIVE="+active, "FAKE_ENABLED="+enabled)
		if ok != (program == "dry_run") {
			t.Fatalf("%s with Vault %s and %s: passed %v\n%s", program, active, enabled, ok, output)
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

func TestRemoteAlphaResetDisposableVaultRefusesAFolderAboveItCannotSee(t *testing.T) {
	scripts := resetHelperCheckout(t)
	helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
	checker := filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
	above := filepath.Dir(filepath.Dir(scripts))
	realPython, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	fakeBin := t.TempDir()
	writeExecutable(t, fakeBin, "python3", `#!/bin/sh
# The custody check runs as "python3 -I - CHECKER" with its program on stdin.
if [ "$1" = "-I" ] && [ "$2" = "-" ]; then
  shift 2
  exec "$REAL_PYTHON3" -I -c 'import os
real_lstat = os.lstat
def lstat(path, *args, **kwargs):
    if path == os.environ.get("FAIL_LSTAT"):
        raise FileNotFoundError(2, "No such file or directory", path)
    return real_lstat(path, *args, **kwargs)
os.lstat = lstat
exec(compile(open(0).read(), "<custody check>", "exec"))' "$@"
fi
exec "$REAL_PYTHON3" "$@"
`)
	env := []string{"PATH=" + fakeBin + string(os.PathListSeparator) + os.Getenv("PATH"), "REAL_PYTHON3=" + realPython, "CHECKER=" + checker}

	// Control: the same python3 with no failing folder passes the checkout.
	output, ok, _ := runResetHelperFunctions(t, helper, `workload_auth_checker_problems "$CHECKER"`, env...)
	if !ok || output != "" {
		t.Fatalf("custody check through the stand-in python3: ok=%v\n%s", ok, output)
	}
	output, ok, _ = runResetHelperFunctions(t, helper, `workload_auth_checker_problems "$CHECKER"`, append(env, "FAIL_LSTAT="+above)...)
	if want := above + ": No such file or directory\n"; ok || output != want {
		t.Fatalf("custody check with a folder above it cannot see: ok=%v %q, want %q", ok, output, want)
	}
	output, ok, _ = runResetHelperFunctions(t, helper, "require_safe_workload_auth_checker", append(env, "FAIL_LSTAT="+above, "REMOTE_ALPHA_WORKLOAD_AUTH_CHECKER="+checker)...)
	if ok || !strings.Contains(output, "--post-unseal-check: refusing to run "+checker+" with sudo, someone other than root and ") || !strings.Contains(output, "("+above+": No such file or directory)") {
		t.Fatalf("run's check with a folder above it cannot see: ok=%v\n%s", ok, output)
	}
}

// The contract states where the checker comes from and when the helper
// refuses it, and keeps the Mac-side refresh command free of a named home.
func TestRemoteAlphaResetDisposableVaultDocsNameTheCheckerRule(t *testing.T) {
	section := compactDocSection(t, mustRead(t, ".docs/system_overview/remote_supported_host_alpha.md"), "### Disposable Vault reset/rebootstrap helper", "### Remote Vault evidence")
	assertContainsAll(t, "reset helper docs section", section,
		"The checker is the one named by `--workload-auth-checker`, else `scripts/remote_alpha_vault_workload_auth_check.sh` in the checkout that holds the helper; it is never searched for.",
		"The helper resolves that path once per run, before changing anything, to an absolute path with no `..`, `.` or symbolic link, and hands `sudo` exactly that path, so a link that moves during the reset does not change what runs.",
		"It runs it with `sudo` only when nobody but root and the operator can change the scripts folder that holds it (every folder from `/` down belongs to root or the operator and is writable by neither its group nor others unless it has the sticky bit; everything in it belongs to root or the operator, is a folder or a regular file, and is writable by neither its group nor others; no symbolic link), and it checks that before changing anything and again right before running it",
		`cd "$HOME/Repositories/Infrastructure Manager"`,
	)
}

// Dry-run names the checker --post-unseal-check would run, or says why
// there is none or why it would be refused.
func TestRemoteAlphaResetDisposableVaultDryRunReportsTheChecker(t *testing.T) {
	scripts := resetHelperCheckout(t)
	helper := filepath.Join(scripts, "remote_alpha_reset_disposable_vault.sh")
	checker := filepath.Join(scripts, "remote_alpha_vault_workload_auth_check.sh")
	stage := t.TempDir()
	writeExecutable(t, stage, "remote_alpha_reset_disposable_vault.sh", mustRead(t, helper))

	cases := []struct {
		name, helper, given string
		mode                os.FileMode
		want                string
	}{
		{name: "safe", helper: helper, mode: 0o755, want: "[INFO] Workload-auth checker: " + checker + "\n"},
		{name: "refused", helper: helper, mode: 0o775, want: "[WARN] Workload-auth checker " + checker + " would be refused: " + checker + " is writable by its group or others (0775)\n"},
		{name: "missing", helper: filepath.Join(stage, "remote_alpha_reset_disposable_vault.sh"), mode: 0o755, want: "[WARN] Workload-auth checker not found at " + filepath.Join(stage, "remote_alpha_vault_workload_auth_check.sh") + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chmod(checker, tc.mode); err != nil {
				t.Fatal(err)
			}
			output, ok, _ := runResetHelperFunctions(t, tc.helper, "report_workload_auth_checker")
			if !ok || output != tc.want {
				t.Fatalf("got ok=%v %q, want %q", ok, output, tc.want)
			}
		})
	}

	cmd := exec.Command("/bin/bash", "-c", "set -euo pipefail\nsource /dev/stdin\nreport_workload_auth_checker")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	cmd.Stdin = strings.NewReader(mustRead(t, helper))
	output, err := cmd.CombinedOutput()
	if want := "[WARN] Workload-auth checker: none (this helper is not in an ES checkout and --workload-auth-checker was not given)\n"; err != nil || string(output) != want {
		t.Fatalf("helper read from standard input: err=%v %q, want %q", err, output, want)
	}
}
