package scripts_test

// Tests that the Remote Alpha root helpers refuse a planted output folder
// before they write anything into it. TestRemoteAlphaRootHelperRefusesPlantedArtifactFolder
// covers the runtime identity summary and scripts/remote_alpha_deploy_es_binaries.sh
// (TestRemoteAlphaESBinaryDeploymentApplyChecksItsFoldersBeforeItWrites); the
// table below covers eleven other scripts that carry the check, each run
// through the part of the script that uses its output path.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runRemoteAlphaOutputDirMain sources script and calls main with args, after
// giving the test a PATH with a stand-in id that reports root.
func runRemoteAlphaOutputDirMain(t *testing.T, fakeBin, script, main string, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	helperPath := filepath.Join(executionSubstrateRepoRoot, script)
	body := fmt.Sprintf("set -euo pipefail\nsource %q\n%s \"$@\"\n", helperPath, main)
	cmd := exec.Command("/bin/bash", append([]string{"-c", body, "remote-alpha-output-dir-planted-test"}, args...)...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = envWithPath(fakeBin, extraEnv...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func remoteAlphaOutputDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func requireRemoteAlphaOutputDirOnlyRefusal(t *testing.T, output string) {
	t.Helper()
	trimmed := strings.TrimSpace(output)
	if strings.Contains(trimmed, "\n") || !strings.HasPrefix(trimmed, "remote alpha output folder: ") {
		t.Fatalf("expected only the output folder refusal, got:\n%s", output)
	}
}

func TestRemoteAlphaOutputDirRootHelpersRefusePlantedOutputFolder(t *testing.T) {
	const seededSummary = "{\"vault\":{\"address\":\"https://127.0.0.1:8200\"}}\n"
	type row struct {
		name string
		// seed is the existing summary behind the planted folder, for the one
		// script that reads a summary instead of writing one. forbid is text
		// from that summary that must not appear: the script refuses the
		// folder and never reads the summary behind it.
		seed   string
		forbid []string
		run    func(t *testing.T, fakeBin, outputPath string) (string, error)
	}
	rows := []row{
		{
			name:   "reset disposable vault summary",
			seed:   seededSummary,
			forbid: []string{"https://127.0.0.1:8200"},
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				t.Helper()
				output, ok, _ := runResetHelperFunctions(t,
					repoPath("scripts/remote_alpha_reset_disposable_vault.sh"),
					fmt.Sprintf("VAULT_WORKLOAD_AUTH_SUMMARY_PATH=%q\nsummary_field vault.address", outputPath))
				if ok {
					return output, nil
				}
				return output, fmt.Errorf("summary_field exited with a refusal")
			},
		},
		{
			name: "ES service TLS renew",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_es_service_tls_renew.sh",
					"remote_alpha_es_service_tls_renew_main", nil,
					"--status", "--summary-path", outputPath)
			},
		},
		{
			name: "operator healthcheck TLS renew",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_operator_healthcheck_tls_renew.sh",
					"remote_alpha_operator_healthcheck_tls_renew_main", nil,
					"--status", "--summary-path", outputPath)
			},
		},
		{
			name: "harden AGS service",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_harden_ags_service.sh",
					"remote_alpha_ags_hardening_main", nil,
					"--summary-path", outputPath)
			},
		},
		{
			name: "harden ARS service",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_harden_ars_service.sh",
					"remote_alpha_ars_hardening_main",
					[]string{"remote_alpha_ars_hardening_expected_user_identity_lock_path=" + filepath.Join(t.TempDir(), "user-identity.lock")},
					"--summary-path", outputPath)
			},
		},
		{
			name: "harden EGS service",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_harden_egs_service.sh",
					"remote_alpha_egs_hardening_main",
					[]string{"remote_alpha_egs_hardening_expected_user_identity_lock_path=" + filepath.Join(t.TempDir(), "user-identity.lock")},
					"--summary-path", outputPath)
			},
		},
		{
			name: "normal-shell runtime image check",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_normal_shell_runtime_image_check.sh",
					"remote_alpha_runtime_image_check_main", nil,
					"--summary-path", outputPath)
			},
		},
		{
			name: "Vault workload-auth check",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_vault_workload_auth_check.sh",
					"remote_alpha_vault_workload_auth_check_main", nil,
					"--summary-path", outputPath)
			},
		},
		{
			name: "Vault service-user migration",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				t.Helper()
				output, err := runSourcedVaultServiceUserMigrationHelper(t, envWithPath(fakeBin),
					fmt.Sprintf("remote_alpha_migrate_vault_service_user_main --summary-path %q", outputPath))
				return string(output), err
			},
		},
		{
			name: "ES config/TLS prep",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				t.Helper()
				output, err := runSourcedESConfigTLSPrepHelper(t, envWithPath(fakeBin),
					fmt.Sprintf("remote_alpha_es_config_tls_prep_main --check-only --summary-path %q", outputPath))
				return string(output), err
			},
		},
		{
			name: "Vault workload-auth bootstrap",
			run: func(t *testing.T, fakeBin, outputPath string) (string, error) {
				return runRemoteAlphaOutputDirMain(t, fakeBin,
					"scripts/internal/remote_alpha_vault_workload_auth_bootstrap.sh",
					"remote_alpha_vault_workload_auth_bootstrap_main",
					[]string{"REMOTE_ALPHA_BOOTSTRAP_SUMMARY_PATH=" + outputPath})
			},
		},
	}

	for _, tc := range rows {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, plantedKind := range []string{"symbolic link", "folder others can write"} {
				plantedKind := plantedKind
				t.Run(plantedKind, func(t *testing.T) {
					base := remoteAlphaOutputDirTempDir(t)
					fakeBin := filepath.Join(base, "bin")
					if err := os.Mkdir(fakeBin, 0o755); err != nil {
						t.Fatalf("mkdir fake bin: %v", err)
					}
					writeExecutable(t, fakeBin, "id", `#!/bin/sh
if [ "$1" = "-u" ]; then
  echo 0
  exit 0
fi
exec /usr/bin/id "$@"
`)

					planted := filepath.Join(base, "execution-substrate-remote-alpha")
					var holder, want string
					switch plantedKind {
					case "symbolic link":
						holder = filepath.Join(base, "victim")
						if err := os.Mkdir(holder, 0o755); err != nil {
							t.Fatalf("mkdir victim: %v", err)
						}
						if err := os.Symlink(holder, planted); err != nil {
							t.Fatalf("plant link: %v", err)
						}
						want = planted + " is not a directory or is a symbolic link"
					case "folder others can write":
						holder = planted
						if err := os.Mkdir(holder, 0o755); err != nil {
							t.Fatalf("mkdir planted folder: %v", err)
						}
						if err := os.Chmod(holder, 0o777); err != nil {
							t.Fatalf("chmod planted folder: %v", err)
						}
						want = planted + " can be written by its group or others"
					}
					outputPath := filepath.Join(planted, "summary.json")
					if tc.seed != "" {
						if err := os.WriteFile(outputPath, []byte(tc.seed), 0o600); err != nil {
							t.Fatalf("write planted summary: %v", err)
						}
					}
					before := remoteAlphaOutputDirNames(t, holder)

					output, err := tc.run(t, fakeBin, outputPath)
					requireRemoteAlphaOutputDirRefusal(t, output, err, planted, want)
					requireRemoteAlphaOutputDirOnlyRefusal(t, output)
					if len(tc.forbid) > 0 {
						assertContainsNone(t, "refusal output", output, tc.forbid...)
					}
					if after := remoteAlphaOutputDirNames(t, holder); !slices.Equal(before, after) {
						t.Fatalf("%s changed during refusal: before %v, after %v", holder, before, after)
					}
					if tc.seed != "" && mustRead(t, outputPath) != tc.seed {
						t.Fatalf("seeded summary behind the planted folder changed:\n%s", mustRead(t, outputPath))
					}
				})
			}
		})
	}
}
