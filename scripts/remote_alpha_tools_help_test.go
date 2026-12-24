package scripts_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A Remote Alpha tool asked for --help (or -h) prints its usage on stdout
// and exits 0, also when a normal user asks: the root check comes after the
// arguments are read. Before, nine tools printed their usage and exited 1,
// and five wrappers checked for root before they read their arguments, so
// a normal user's --help ended in "must run as root" (backlog
// QA-SCRIPTS-MISC; strategy/duet-scripts-defect-classes-sweep-research.md
// class 7). The root check is still there for every run that is not a help
// request.
func TestRemoteAlphaToolsHelpExitsZeroForANormalUser(t *testing.T) {
	// id -u answers 1000 whoever runs the tests, so root runs check the
	// normal user's path too.
	fakeBin := t.TempDir()
	if err := os.WriteFile(filepath.Join(fakeBin, "id"), []byte("#!/bin/sh\nif [ \"$1\" = \"-u\" ] && [ $# -eq 1 ]; then echo 1000; exit 0; fi\nexec /usr/bin/id \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	toolCalls := filepath.Join(t.TempDir(), "tool-calls.log")
	for _, name := range []string{"ssh", "scp", "go"} {
		writeExecutable(t, fakeBin, name, fmt.Sprintf("#!/bin/sh\nprintf '%%s %%s\\n' %q \"$*\" >> %q\nexit 0\n", name, toolCalls))
	}
	run := func(t *testing.T, args ...string) (string, string, int) {
		t.Helper()
		cmd := exec.Command("bash", args...)
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"PATH=" + fakeBin + ":/usr/bin:/bin", "HOME=" + cmd.Dir, "LC_ALL=C"}
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			exitErr, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("%v: %v", args, err)
			}
			code = exitErr.ExitCode()
		}
		return stdout.String(), stderr.String(), code
	}
	for _, tool := range []struct {
		wrapper string
		// rootRefusal is what a normal user's run without --help says,
		// or "" where the tool's check-only mode runs without root.
		rootRefusal string
	}{
		{"scripts/remote_alpha_harden_ags_service.sh", "must run as root"},
		{"scripts/remote_alpha_harden_ars_service.sh", "must run as root"},
		{"scripts/remote_alpha_harden_egs_service.sh", "must run as root"},
		{"scripts/remote_alpha_normal_shell_runtime_image_check.sh", "must run as root"},
		{"scripts/remote_alpha_vault_workload_auth_check.sh", "must run as root"},
		{"scripts/remote_alpha_prepare_es_config_tls.sh", "must run as root"},
		{"scripts/remote_alpha_migrate_vault_service_user.sh", ""},
		{"scripts/remote_alpha_runtime_security_boundary_check.sh", ""},
		{"scripts/remote_alpha_deploy_es_binaries.sh", ""},
	} {
		t.Run(filepath.Base(tool.wrapper), func(t *testing.T) {
			t.Parallel()
			for _, flag := range []string{"--help", "-h"} {
				stdout, stderr, code := run(t, repoPath(tool.wrapper), flag)
				if code != 0 || !strings.HasPrefix(stdout, "Usage:") || stderr != "" {
					t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 0, the usage on stdout and nothing on stderr", flag, code, stdout, stderr)
				}
			}
			if _, stderr, code := run(t, repoPath(tool.wrapper), "--no-such-option"); code == 0 || !strings.Contains(stderr, "unknown argument: --no-such-option") {
				t.Errorf("an unknown option: exit %d, stderr %q; want a refusal", code, stderr)
			}
			if tool.rootRefusal != "" {
				if _, stderr, code := run(t, repoPath(tool.wrapper)); code == 0 || !strings.Contains(stderr, tool.rootRefusal) {
					t.Errorf("a normal user's run: exit %d, stderr %q; want %q", code, stderr, tool.rootRefusal)
				}
			}
		})
	}
	// Each parser starts its help flag at false, so a flag of that name in
	// the caller's environment does not turn a real run into a help request.
	for _, parser := range []struct{ file, function, flag string }{
		{"remote_alpha_harden_ags_service.sh", "remote_alpha_ags_hardening_parse_args", "REMOTE_ALPHA_AGS_HARDENING_SHOW_HELP"},
		{"remote_alpha_harden_ars_service.sh", "remote_alpha_ars_hardening_parse_args", "REMOTE_ALPHA_ARS_HARDENING_SHOW_HELP"},
		{"remote_alpha_harden_egs_service.sh", "remote_alpha_egs_hardening_parse_args", "REMOTE_ALPHA_EGS_HARDENING_SHOW_HELP"},
		{"remote_alpha_prepare_es_config_tls.sh", "remote_alpha_es_config_tls_prep_parse_args", "REMOTE_ALPHA_ES_CONFIG_TLS_PREP_SHOW_HELP"},
		{"remote_alpha_migrate_vault_service_user.sh", "remote_alpha_migrate_vault_service_user_parse_args", "REMOTE_ALPHA_MIGRATE_VAULT_SERVICE_USER_SHOW_HELP"},
		{"remote_alpha_runtime_security_boundary_check.sh", "remote_alpha_runtime_security_boundary_parse_args", "REMOTE_ALPHA_RUNTIME_SECURITY_BOUNDARY_SHOW_HELP"},
		{"remote_alpha_normal_shell_runtime_image_check.sh", "remote_alpha_runtime_image_parse_args", "REMOTE_ALPHA_RUNTIME_IMAGE_SHOW_HELP"},
		{"remote_alpha_vault_workload_auth_check.sh", "remote_alpha_vault_workload_auth_parse_args", "REMOTE_ALPHA_VAULT_WORKLOAD_AUTH_SHOW_HELP"},
	} {
		t.Run(parser.function+" clears an inherited help flag", func(t *testing.T) {
			t.Parallel()
			script := `set -euo pipefail
source "$1"
"$2"
printf '%s' "${!3}"`
			cmd := exec.Command("bash", "-c", script, "_", repoPath("scripts/internal/"+parser.file), parser.function, parser.flag)
			cmd.Dir = t.TempDir()
			cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + cmd.Dir, "LC_ALL=C", "REPO_ROOT=" + executionSubstrateRepoRoot, parser.flag + "=true"}
			out, err := cmd.CombinedOutput()
			if err != nil || string(out) != "false" {
				t.Errorf("after parsing no arguments with %s=true in the environment: %v, %q; want the flag false", parser.flag, err, out)
			}
		})
	}
	// The ES binary deployment's host route, which its stage step runs on
	// the host: its own help check after the arguments is now reached.
	t.Run("ES binary deployment host route", func(t *testing.T) {
		t.Parallel()
		script := `set -euo pipefail
REPO_ROOT=$1
source "${REPO_ROOT}/scripts/internal/remote_alpha_deploy_es_binaries.sh"
remote_alpha_deploy_es_binaries_host_main "$2"`
		for _, flag := range []string{"--help", "-h"} {
			stdout, stderr, code := run(t, "-c", script, "_", executionSubstrateRepoRoot, flag)
			if code != 0 || !strings.HasPrefix(stdout, "Usage:") || stderr != "" {
				t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 0, the usage on stdout and nothing on stderr", flag, code, stdout, stderr)
			}
		}
	})
	// A wrapper whose route goes over SSH prints its help and stops before it
	// looks for or calls ssh, scp or go, wherever the flag sits in the options.
	t.Run("SSH routes stop for help before calling a tool", func(t *testing.T) {
		t.Parallel()
		outputDir := filepath.Join(t.TempDir(), "output")
		for _, wrapper := range []string{
			"scripts/remote_alpha_deploy_es_binaries.sh",
			"scripts/remote_alpha_stage_es_config_tls_prep.sh",
		} {
			for _, args := range [][]string{
				{"--help", "--ssh-target", "ds@m75q-test", "--apply", "--output-dir", outputDir},
				{"--ssh-target", "ds@m75q-test", "--apply", "--output-dir", outputDir, "--help"},
				{"--ssh-target", "ds@m75q-test", "--apply", "--output-dir", outputDir, "-h"},
			} {
				stdout, stderr, code := run(t, append([]string{repoPath(wrapper)}, args...)...)
				if code != 0 || !strings.HasPrefix(stdout, "Usage:") || stderr != "" {
					t.Errorf("%s %v: exit %d, stdout %q, stderr %q; want exit 0, the usage on stdout and nothing on stderr", wrapper, args, code, stdout, stderr)
				}
			}
		}
		if got := readIfExists(toolCalls); got != "<missing>" {
			t.Errorf("help ran a tool: %q", got)
		}
	})
}
