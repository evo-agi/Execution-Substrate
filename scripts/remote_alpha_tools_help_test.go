package scripts_test

import (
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
}
